package launchd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/fsutil"
	"github.com/tiptop32/twarp/internal/geo"
	"github.com/tiptop32/twarp/internal/ipc"
	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/singbox"
	"github.com/tiptop32/twarp/internal/sysexec"
	"github.com/tiptop32/twarp/internal/xray"
)

// FS isolates filesystem changes made by Install and Uninstall.
type FS interface {
	MkdirAll(path string, mode fs.FileMode) error
	Chown(path string, uid, gid int) error
	WriteFile(path string, data []byte, mode fs.FileMode) error
	WriteFileOwned(path string, data []byte, mode fs.FileMode, uid, gid int) error
	WriteFileCandidate(path string, data []byte, mode fs.FileMode) (string, error)
	PromoteFile(candidatePath, path string) error
	ReadFile(path string) ([]byte, error)
	Remove(path string) error
	Stat(path string) (os.FileInfo, error)
}

// OSFS applies filesystem operations to the host.
type OSFS struct{}

// MkdirAll delegates to os.MkdirAll.
func (OSFS) MkdirAll(path string, mode fs.FileMode) error { return os.MkdirAll(path, mode) }

// Chown delegates to os.Chown.
func (OSFS) Chown(path string, uid, gid int) error { return os.Chown(path, uid, gid) }

// WriteFile atomically replaces path with data and exactly mode. Unlike
// os.WriteFile it never keeps the permissions of an existing file, so a
// config.json that was once world-readable cannot stay that way.
func (OSFS) WriteFile(path string, data []byte, mode fs.FileMode) error {
	return fsutil.WriteFileAtomic(path, data, mode)
}

// WriteFileOwned sets ownership on the open temporary file before replacement.
func (OSFS) WriteFileOwned(path string, data []byte, mode fs.FileMode, uid, gid int) error {
	return fsutil.WriteFileAtomicOwned(path, data, mode, uid, gid)
}

// WriteFileCandidate writes a synced file beside path without replacing path.
func (OSFS) WriteFileCandidate(path string, data []byte, mode fs.FileMode) (string, error) {
	return fsutil.WriteFileCandidate(path, data, mode)
}

// PromoteFile atomically replaces path with a validated candidate.
func (OSFS) PromoteFile(candidatePath, path string) error {
	return fsutil.PromoteFile(candidatePath, path)
}

// Remove delegates to os.Remove.
func (OSFS) Remove(path string) error { return os.Remove(path) }

// ReadFile delegates to os.ReadFile.
func (OSFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Stat delegates to os.Stat.
func (OSFS) Stat(path string) (os.FileInfo, error) { return os.Stat(path) }

// Deps contains all operating-system boundaries used by lifecycle operations.
type Deps struct {
	Runner     sysexec.Runner
	Sys        config.Sys
	FS         FS
	Executable func() (string, error)
}

// Options contains resolved inputs and prepared render operations for Install.
type Options struct {
	Paths        config.Paths
	Config       config.Config
	Secrets      config.Secrets
	GeoUpdate    func(context.Context) error
	LockState    func() (func(), error)
	RenderConfig func() ([]byte, error)
	WriteRuleSet func(dir string, uid, gid int) error
}

// Install validates the host, prepares sing-box files, and loads both system services.
func Install(ctx context.Context, deps Deps, options Options) error {
	if deps.Sys == nil || deps.Sys.Geteuid() != 0 {
		return errors.New("run with sudo")
	}
	uid, gid, ownerName, ok := config.Owner(deps.Sys)
	if !ok {
		return errors.New("run with sudo: SUDO_UID and SUDO_GID are required")
	}
	if ownerName == "" {
		return errors.New("run with sudo: SUDO_USER is required to record the twarpd owner")
	}
	if options.Paths.SingBox == "" {
		return errors.New("sing-box executable is not configured")
	}
	if deps.Runner == nil || deps.FS == nil {
		return errors.New("install dependencies are incomplete")
	}
	if _, err := singbox.Version(ctx, deps.Runner, options.Paths.SingBox); err != nil {
		return err
	}
	conflict, err := DetectConflict(ctx, deps.Runner, options.Config.GatewayOnly)
	if err != nil {
		return err
	}
	if conflict.Hint != "" {
		return errors.New(conflict.Hint)
	}
	if err := CheckBrewService(ctx, deps.Runner, uid); err != nil {
		return err
	}
	if deps.Executable == nil {
		return errors.New("resolve twarp executable: dependency is unavailable")
	}
	executable, err := deps.Executable()
	if err != nil {
		return fmt.Errorf("resolve twarp executable: %w", err)
	}
	singBoxPlist, err := SingBoxPlist(options.Paths)
	if err != nil {
		return err
	}
	var geoPlist []byte
	if !options.Config.GatewayOnly {
		geoPlist, err = GeoPlist(executable, options.Paths.Out)
		if err != nil {
			return err
		}
	}
	daemonPlist, err := DaemonPlist(executable, options.Paths.Out, Owner{UID: uid, GID: gid, User: ownerName})
	if err != nil {
		return err
	}

	directories := []string{options.Paths.RulesDir()}
	if !options.Config.GatewayOnly {
		directories = append(directories, options.Paths.GeoDir())
	}
	directories = append(directories, logDir, workingDir)
	for _, directory := range directories {
		if err := deps.FS.MkdirAll(directory, 0o755); err != nil {
			return fmt.Errorf("create directory %q: %w", directory, err)
		}
	}
	if err := deps.FS.Chown(options.Paths.RulesDir(), uid, gid); err != nil {
		return fmt.Errorf("give rule-set directory to sudo user: %w", err)
	}

	if !options.Config.GatewayOnly {
		missingGeo, err := geoFilesMissing(deps.FS, options.Paths.GeoDir(), options.Config.VPN.ForceProviderDomains)
		if err != nil {
			return err
		}
		if missingGeo {
			if options.GeoUpdate == nil {
				return errors.New("geo update is unavailable")
			}
			if err := options.GeoUpdate(ctx); err != nil {
				return fmt.Errorf("update geo rule-sets: %w", err)
			}
		}
	}

	if options.LockState == nil || options.RenderConfig == nil || options.WriteRuleSet == nil {
		return errors.New("render operations are incomplete")
	}
	releaseState, err := options.LockState()
	if err != nil {
		return fmt.Errorf("lock gateway state: %w", err)
	}
	defer func() { releaseState() }()
	ruleSetPath := render.RuleSetPath(options.Paths.RulesDir())
	previousRuleSet, readErr := deps.FS.ReadFile(ruleSetPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read installed gateway rule-set: %w", readErr)
	}
	previousConfig, configReadErr := deps.FS.ReadFile(options.Paths.OutConfig())
	if configReadErr != nil && !errors.Is(configReadErr, os.ErrNotExist) {
		return fmt.Errorf("read installed sing-box config: %w", configReadErr)
	}
	if err := xray.CheckPorts(ctx, deps.Runner, uid, options.Config.VPN.Tunnels); err != nil {
		return err
	}
	listeners := render.LoopbackListeners(options.Config)
	if _, err := singbox.CheckLoopbackPorts(ctx, deps.Runner, listeners, previousConfig); err != nil {
		return err
	}
	restoreRuleSet := func(cause error) error {
		var restoreErr error
		if readErr == nil {
			restoreErr = deps.FS.WriteFileOwned(ruleSetPath, previousRuleSet, 0o644, uid, gid)
		} else {
			restoreErr = deps.FS.Remove(ruleSetPath)
			if errors.Is(restoreErr, os.ErrNotExist) {
				restoreErr = nil
			}
		}
		if restoreErr != nil {
			return errors.Join(cause, fmt.Errorf("restore gateway rule-set: %w", restoreErr))
		}
		return cause
	}
	restoreConfig := func(cause error) error {
		var restoreErr error
		if configReadErr == nil {
			restoreErr = deps.FS.WriteFile(options.Paths.OutConfig(), previousConfig, 0o600)
		} else {
			restoreErr = deps.FS.Remove(options.Paths.OutConfig())
			if errors.Is(restoreErr, os.ErrNotExist) {
				restoreErr = nil
			}
		}
		if restoreErr != nil {
			return errors.Join(cause, fmt.Errorf("restore sing-box config: %w", restoreErr))
		}
		return cause
	}
	configJSON, err := options.RenderConfig()
	if err != nil {
		return fmt.Errorf("render sing-box config: %w", err)
	}
	candidatePath, err := deps.FS.WriteFileCandidate(options.Paths.OutConfig(), configJSON, 0o600)
	if err != nil {
		return fmt.Errorf("write candidate sing-box config: %w", err)
	}
	discardCandidate := func(cause error) error {
		if err := deps.FS.Remove(candidatePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(cause, fmt.Errorf("remove candidate sing-box config: %w", err))
		}
		return cause
	}
	if err := options.WriteRuleSet(options.Paths.RulesDir(), uid, gid); err != nil {
		return restoreRuleSet(discardCandidate(fmt.Errorf("write gateway rule-set: %w", err)))
	}
	if err := singbox.Check(ctx, deps.Runner, options.Paths.SingBox, candidatePath); err != nil {
		return restoreRuleSet(discardCandidate(err))
	}
	// Prepare every service file before unloading the running tunnel. A file
	// write failure must not take down an otherwise healthy service.
	if err := deps.FS.WriteFile(SingBoxPlistPath, singBoxPlist, 0o644); err != nil {
		return restoreRuleSet(discardCandidate(fmt.Errorf("write sing-box plist: %w", err)))
	}
	if !options.Config.GatewayOnly {
		if err := deps.FS.WriteFile(GeoPlistPath, geoPlist, 0o644); err != nil {
			return restoreRuleSet(discardCandidate(fmt.Errorf("write geo plist: %w", err)))
		}
	}
	if err := deps.FS.WriteFile(DaemonPlistPath, daemonPlist, 0o644); err != nil {
		return restoreRuleSet(discardCandidate(fmt.Errorf("write twarpd plist: %w", err)))
	}
	if err := deps.FS.WriteFile(NewsyslogPath, NewsyslogConfig(), 0o644); err != nil {
		return restoreRuleSet(discardCandidate(fmt.Errorf("write newsyslog config: %w", err)))
	}
	if err := deps.FS.PromoteFile(candidatePath, options.Paths.OutConfig()); err != nil {
		return restoreConfig(restoreRuleSet(discardCandidate(fmt.Errorf("promote sing-box config: %w", err))))
	}
	failAfterPromotion := func(cause error) error {
		return restoreConfig(restoreRuleSet(cause))
	}
	// Normal mode needs the updater. Do not remove an existing updater for
	// selective mode until the replacement tunnel and daemon have started.
	geoTarget := "system/" + sysexec.GeoLabel
	if !options.Config.GatewayOnly {
		if err := sysexec.Bootout(ctx, deps.Runner, geoTarget); err != nil {
			return failAfterPromotion(fmt.Errorf("unload existing geo service: %w", err))
		}
		if err := sysexec.Bootstrap(ctx, deps.Runner, "system", GeoPlistPath); err != nil {
			return failAfterPromotion(fmt.Errorf("load geo service: %w", err))
		}
	}

	if err := sysexec.Bootout(ctx, deps.Runner, sysexec.SystemTarget()); err != nil {
		return failAfterPromotion(fmt.Errorf("unload existing sing-box service: %w", err))
	}
	if err := sysexec.Enable(ctx, deps.Runner, sysexec.SystemTarget()); err != nil {
		return failAfterPromotion(fmt.Errorf("enable sing-box service: %w", err))
	}
	if err := sysexec.Bootstrap(ctx, deps.Runner, "system", SingBoxPlistPath); err != nil {
		return failAfterPromotion(fmt.Errorf("load sing-box service: %w", err))
	}
	if err := singbox.WaitLoopbackPorts(ctx, deps.Runner, sysexec.SystemTarget(), listeners); err != nil {
		failure := failAfterPromotion(err)
		if bootoutErr := sysexec.Bootout(ctx, deps.Runner, sysexec.SystemTarget()); bootoutErr != nil {
			return errors.Join(failure, fmt.Errorf("unload failed sing-box config: %w", bootoutErr))
		}
		if configReadErr == nil {
			if reloadErr := sysexec.Bootstrap(ctx, deps.Runner, "system", SingBoxPlistPath); reloadErr != nil {
				return errors.Join(failure, fmt.Errorf("load restored sing-box config: %w", reloadErr))
			}
		}
		return failure
	}
	releaseState()
	releaseState = func() {}

	// twarpd last: the tunnel is up by now and a daemon failure must not take
	// it down; sudo twarp start|stop|apply keep working without it.
	// Reinstalling restarts it with the new plist.
	if err := sysexec.Bootout(ctx, deps.Runner, sysexec.DaemonTarget()); err != nil {
		return fmt.Errorf("sing-box is running, but unloading the old twarpd failed: %w", err)
	}
	if err := sysexec.Bootstrap(ctx, deps.Runner, "system", DaemonPlistPath); err != nil {
		return fmt.Errorf("sing-box is running, but loading twarpd failed: %w", err)
	}
	if options.Config.GatewayOnly {
		if err := sysexec.Bootout(ctx, deps.Runner, geoTarget); err != nil {
			return fmt.Errorf("gateway-only tunnel is running, but unloading the geo service failed: %w", err)
		}
		if err := deps.FS.Remove(GeoPlistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("gateway-only tunnel is running, but removing the geo plist failed: %w", err)
		}
	}
	return nil
}

// Uninstall unloads and removes twarp service definitions while preserving config and state.
func Uninstall(ctx context.Context, deps Deps) error {
	if deps.Sys == nil || deps.Sys.Geteuid() != 0 {
		return errors.New("run with sudo")
	}
	if deps.Runner == nil || deps.FS == nil {
		return errors.New("uninstall dependencies are incomplete")
	}

	var uninstallErrors []error
	if err := sysexec.Bootout(ctx, deps.Runner, sysexec.SystemTarget()); err != nil {
		uninstallErrors = append(uninstallErrors, fmt.Errorf("unload sing-box service: %w", err))
	}
	if err := sysexec.Bootout(ctx, deps.Runner, "system/"+sysexec.GeoLabel); err != nil {
		uninstallErrors = append(uninstallErrors, fmt.Errorf("unload geo service: %w", err))
	}
	if err := sysexec.Bootout(ctx, deps.Runner, sysexec.DaemonTarget()); err != nil {
		uninstallErrors = append(uninstallErrors, fmt.Errorf("unload twarpd: %w", err))
	}
	for _, path := range []string{SingBoxPlistPath, GeoPlistPath, DaemonPlistPath, NewsyslogPath, ipc.SocketPath(deps.Sys.Getenv)} {
		if err := deps.FS.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			uninstallErrors = append(uninstallErrors, fmt.Errorf("remove %q: %w", path, err))
		}
	}
	return errors.Join(uninstallErrors...)
}

func geoFilesMissing(filesystem FS, directory string, forceProviders bool) (bool, error) {
	for _, source := range geo.RequiredSources(forceProviders) {
		path := filepath.Join(directory, source.Name)
		if _, err := filesystem.Stat(path); errors.Is(err, os.ErrNotExist) {
			return true, nil
		} else if err != nil {
			return false, fmt.Errorf("inspect geo rule-set %q: %w", path, err)
		}
	}
	return false, nil
}
