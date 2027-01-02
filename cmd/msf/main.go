package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scoltzero/msf/internal/cloudflareredirect"
	"github.com/scoltzero/msf/internal/server"
	"golang.org/x/term"
)

var (
	version               = "0.1.0-dev"
	buildCommit           = "unknown"
	buildTag              = "unknown"
	buildTagCommit        = "unknown"
	buildSourceCommit     = "unknown"
	buildDirty            = "unknown"
	buildTime             = ""
	defaultGitHubRepoSlug = "scoltzero/msf"
)

var (
	currentEUID                        = os.Geteuid
	systemdServiceDir                  = "/etc/systemd/system"
	uninstallStdin           io.Reader = os.Stdin
	uninstallStdout          io.Writer = os.Stdout
	menuBarTokenStdout       io.Writer = os.Stdout
	passwordResetStdout      io.Writer = os.Stdout
	passwordResetReadSecret            = readPasswordFromTerminal
	uninstallInputIsTerminal           = defaultInputIsTerminal
	procRoot                           = "/proc"
	githubReleaseAPIBase               = "https://api.github.com"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	command := "serve"
	if len(args) > 0 && args[0] != "-h" && args[0] != "--help" && args[0] != "-v" && args[0] != "--version" {
		command = args[0]
		args = args[1:]
	}

	if command == "cloudflare-redirect" || command == "cf-redirect" {
		return runCloudflareRedirectCLI(args)
	}

	fs := flag.NewFlagSet(command, flag.ExitOnError)
	configDir := fs.String("c", defaultDataDir(), "data/config directory")
	fs.StringVar(configDir, "config", defaultDataDir(), "data/config directory")
	host := fs.String("host", "0.0.0.0", "listen host")
	port := fs.Int("p", 7777, "HTTP listen port")
	fs.IntVar(port, "port", 7777, "HTTP listen port")
	prefix := fs.String("prefix", "/usr/local", "install prefix for uninstall")
	serviceName := fs.String("service-name", "msf", "systemd service name")
	purge := fs.Bool("purge", false, "remove data directory during uninstall")
	yes := fs.Bool("yes", false, "confirm destructive uninstall actions")
	keepData := fs.Bool("keep-data", false, "keep the data directory during uninstall without prompting")
	wait := fs.Bool("wait", true, "wait for stop to complete")
	force := fs.Bool("force", false, "force kill process if graceful stop times out")
	timeout := fs.Duration("timeout", 15*time.Second, "stop/uninstall timeout")
	lines := fs.Int("n", 100, "log lines")
	fs.IntVar(lines, "lines", 100, "log lines")
	repo := fs.String("repo", defaultGitHubRepo(), "GitHub repository for update")
	updateURL := fs.String("url", "", "release tarball URL for update")
	updateSHA256 := fs.String("sha256", "", "expected SHA-256 hex digest for update archive")
	daemon := fs.Bool("d", false, "daemon mode placeholder")
	versionFlag := fs.Bool("v", false, "print version")
	fs.BoolVar(versionFlag, "version", false, "print version")
	versionJSON := fs.Bool("json", false, "print machine-readable JSON for the version command")
	helpAll := fs.Bool("help-all", false, "print full help")
	resetUsername := fs.String("user", "", "administrator username for password reset")
	dryRun := fs.Bool("dry-run", false, "validate migrations on an isolated snapshot without modifying live data")
	_ = fs.Parse(args)
	configExplicit := false
	hostExplicit := false
	portExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "c" || f.Name == "config" {
			configExplicit = true
		}
		if f.Name == "host" {
			hostExplicit = true
		}
		if f.Name == "p" || f.Name == "port" {
			portExplicit = true
		}
	})

	if *versionFlag || command == "version" {
		info := map[string]string{
			"name":          "msf",
			"version":       version,
			"commit":        buildCommit,
			"tag":           buildTag,
			"tag_commit":    buildTagCommit,
			"source_commit": buildSourceCommit,
			"dirty":         buildDirty,
			"build_time":    buildTime,
		}
		if *versionJSON {
			return json.NewEncoder(os.Stdout).Encode(info)
		}
		fmt.Printf("msf %s commit=%s tag=%s source=%s dirty=%s\n", version, buildCommit, buildTag, buildSourceCommit, buildDirty)
		return nil
	}
	if command == "help" || *helpAll {
		printUsage()
		return nil
	}

	switch command {
	case "serve", "":
		if *daemon {
			log.Println("daemon mode is accepted for compatibility; running in foreground")
		}
		return serve(*configDir, *host, *port, *serviceName)
	case "init", "migrate":
		if *dryRun {
			return server.MigrateDataDirDryRun(serverOptions(*configDir))
		}
		return server.MigrateDataDir(serverOptions(*configDir))
	case "network-cleanup":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		dataDir := resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName)
		return server.CleanupManagedLinuxNetworkWithDataDir(ctx, dataDir)
	case "reset-password":
		dataDir := *configDir
		if !configExplicit {
			var err error
			dataDir, err = discoverInstalledDataDir(*serviceName)
			if err != nil {
				return err
			}
		}
		return resetAdminPasswordCLI(dataDir, *resetUsername, fs.Args())
	case "menu-bar-token":
		return issueMenuBarToken(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName))
	case "start":
		return startRuntime(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *host, *port, *serviceName)
	case "status":
		return printStatus(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *serviceName)
	case "stop":
		return stopRuntime(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *wait, *timeout, *force)
	case "restart":
		return restartRuntime(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *host, *port, *serviceName, *timeout, *force)
	case "logs":
		service := "msf"
		if fs.NArg() > 0 {
			service = fs.Arg(0)
		}
		return printLogs(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *serviceName, service, *lines)
	case "switch-core":
		if fs.NArg() < 1 {
			return errors.New("usage: msf switch-core <mihomo|singbox>")
		}
		return switchCoreCLI(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), fs.Arg(0))
	case "doctor":
		return runDoctor(resolveInstalledDataDirOrDefault(*configDir, configExplicit, *serviceName), *serviceName, *versionJSON)
	case "update":
		return updateRuntime(updateOptions{Repo: *repo, URL: *updateURL, SHA256: *updateSHA256, Prefix: *prefix, DataDir: *configDir, DataDirExplicit: configExplicit, Host: *host, HostExplicit: hostExplicit, Port: *port, PortExplicit: portExplicit, ServiceName: *serviceName})
	case "service":
		action := ""
		if fs.NArg() > 0 {
			action = fs.Arg(0)
		}
		return serviceCommand(action, serviceOptions{Prefix: *prefix, DataDir: *configDir, Host: *host, Port: *port, ServiceName: *serviceName})
	case "license":
		action := "status"
		if fs.NArg() > 0 {
			action = fs.Arg(0)
		}
		return licenseCommand(action)
	case "uninstall":
		return uninstallRuntime(uninstallOptions{
			Prefix:          *prefix,
			DataDir:         *configDir,
			ServiceName:     *serviceName,
			Purge:           *purge,
			Yes:             *yes,
			KeepData:        *keepData,
			Timeout:         *timeout,
			DataDirExplicit: configExplicit,
		})
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}

func printUsage() {
	printUsageTo(os.Stdout)
}

func printUsageTo(w io.Writer) {
	fmt.Fprint(w, `MSF 命令行 / Command Line

常用命令 / Common commands:
  msf start                     启动 MSF / Start MSF
  msf status                    查看运行状态 / Show runtime status
  msf stop                      停止 MSF 及其托管组件 / Stop MSF and managed components
  msf restart                   重启 MSF / Restart MSF
  msf logs [msf|mosdns|mihomo|singbox|proxy]  查看日志 / Show logs
  msf switch-core <mihomo|singbox>            切换代理核心 / Switch proxy core
  msf doctor                    检查安装和运行环境 / Check installation and runtime
  msf reset-password [--user 用户名]  安全重置管理员密码 / Securely reset an administrator password
  msf update                    更新 Linux 安装 / Update a Linux installation
  msf uninstall                 卸载 Linux 安装 / Remove a Linux installation
  msf version                   显示版本 / Show version
  msf help                      显示本指南 / Show this guide

密码恢复 / Password recovery:
  通常只需运行 sudo msf reset-password。新密码不写在命令后面，而是在随后出现的隐藏提示中输入两次。
  Usually run sudo msf reset-password. Do not put the password on the command line; enter it twice at the hidden prompts.
  如果有多个管理员：sudo msf reset-password --user <用户名>
  With multiple administrators: sudo msf reset-password --user <username>

高级命令 / Advanced commands:
  msf serve                     前台运行服务，供 systemd、容器和调试使用 / Run in foreground
  msf init                      初始化数据目录 / Initialize the data layout
  msf migrate                   执行数据库迁移并检查数据目录 / Run database migrations and check the data layout
  msf service install|uninstall|status
  msf cloudflare-redirect start|stop|scan|apply|status
  msf menu-bar-token            配对 macOS 菜单栏 / Pair the macOS menu bar
  msf license status|fingerprint

说明 / Notes:
  start 是普通用户的启动命令；serve 不会转入后台，主要由服务管理器调用。
  start is the user-facing command; serve stays in the foreground for service managers.
  数据库迁移会在 MSF 启动时自动执行，通常无需手工运行 migrate。
  Database migrations run automatically at startup; migrate is normally unnecessary.
  update、uninstall 和 service 仅适用于 Linux tarball/systemd；其他平台请使用各自的管理器。
  update, uninstall, and service target Linux tarball/systemd installs; use the platform manager elsewhere.

完整指南 / Full guide:
  https://github.com/scoltzero/msf/blob/main/docs/cli.md (中文)
  https://github.com/scoltzero/msf/blob/main/docs/cli.en.md (English)
`)
}

func readPasswordFromTerminal(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("password input requires an interactive terminal")
	}
	if _, err := fmt.Fprint(passwordResetStdout, prompt); err != nil {
		return "", err
	}
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(passwordResetStdout)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func resetAdminPasswordCLI(dataDir, username string, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: msf reset-password [--user administrator-username]; the new password is entered at the hidden prompts")
	}
	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		return err
	}
	defer app.Close()
	admins, err := app.AdminUsers()
	if err != nil {
		return err
	}
	if len(admins) == 0 {
		return errors.New("no administrator account exists; complete the setup wizard first")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		if len(admins) != 1 {
			names := make([]string, 0, len(admins))
			for _, admin := range admins {
				names = append(names, admin.Username)
			}
			return fmt.Errorf("multiple administrators found (%s); run: msf reset-password --user <username>", strings.Join(names, ", "))
		}
		username = admins[0].Username
	}
	var selected *server.User
	for i := range admins {
		if admins[i].Username == username {
			selected = &admins[i]
			break
		}
	}
	if selected == nil {
		return fmt.Errorf("administrator %q was not found", username)
	}
	password, err := passwordResetReadSecret("新密码 / New password: ")
	if err != nil {
		return err
	}
	confirm, err := passwordResetReadSecret("再次输入 / Confirm password: ")
	if err != nil {
		return err
	}
	if password != confirm {
		return errors.New("passwords do not match")
	}
	if err := app.ResetAdminPassword(username, password); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(passwordResetStdout, "管理员 %s 的密码已重置，现有登录会话已失效。\nPassword reset for administrator %s; existing login sessions are now invalid.\n", username, username); err != nil {
		return err
	}
	if !selected.IsActive {
		_, err = fmt.Fprintln(passwordResetStdout, "注意：该账号仍处于禁用状态。 / Note: this account is still disabled.")
	}
	return err
}

func issueMenuBarToken(dataDir string) error {
	if currentEUID() != 0 {
		return errors.New("menu-bar-token must run as root")
	}
	if runtime.GOOS != "darwin" && !strings.EqualFold(strings.TrimSpace(os.Getenv("MSF_RUNTIME")), "macos") {
		return errors.New("menu-bar-token is only available for the macOS runtime")
	}
	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		return err
	}
	defer app.Close()
	token, err := app.IssueLocalMenuBarToken()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(menuBarTokenStdout, "menu-bar-token:"+token)
	return err
}

// applyDefaultGoMemoryLimit sets a soft GC memory ceiling so the Go runtime
// does not let the heap double freely on memory-constrained side-router
// hosts that also run mihomo and mosdns. It is
// a soft limit: the runtime exceeds it rather than OOM. An explicit
// GOMEMLIMIT env var always wins and is left untouched.
func applyDefaultGoMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	debug.SetMemoryLimit(512 << 20)
}

func serve(dataDir, host string, port int, serviceName string) error {
	applyDefaultGoMemoryLimit()
	opts := serverOptions(dataDir)
	opts.ListenHost = host
	opts.ListenPort = port
	opts.ServiceName = serviceName
	app, err := server.New(opts)
	if err != nil {
		return err
	}
	defer app.Close()
	if err := app.StartLocalControlSocket(); err != nil {
		log.Printf("warning: failed to start local control socket: %v", err)
	}
	resetCtx, resetCancel := context.WithTimeout(context.Background(), 90*time.Second)
	resetCompleted, resetErr := app.CompletePendingFactoryReset(resetCtx)
	resetCancel()
	if resetErr != nil {
		return fmt.Errorf("complete pending factory reset: %w", resetErr)
	}
	app.LogInfo("app/app.go:114", "MSF 后端服务启动中...", nil)
	app.LogInfo("app/app.go:115", "使用配置目录", map[string]any{"path": dataDir})

	if err := app.EnsureBaseLayout(); err != nil {
		return err
	}
	app.StartMaintenanceTasks()
	app.LogInfo("app/app.go:158", "已生成配置文件并落地当前有效 JWT 密钥", map[string]any{"file": filepath.Join(dataDir, "configs/app.yaml")})
	app.LogInfo("app/app.go:173", "JWT配置初始化成功", nil)
	app.LogInfo("app/app.go:182", "数据库初始化成功", nil)
	app.LogInfo("supervisor/manager.go:160", "Supervisord配置生成成功", map[string]any{"config": filepath.Join(dataDir, "configs/supervisor/supervisord.conf")})
	app.LogInfo("supervisor/manager.go:219", "Supervisord Manager 初始化成功", nil)
	app.LogInfo("app/app.go:209", "Supervisor 初始化成功", nil)
	app.LogInfo("app/app.go:217", "服务管理器初始化成功", nil)
	app.LogInfo("app/app.go:221", "系统监控器初始化成功", nil)
	app.LogInfo("app/app.go:235", "许可证未启用", map[string]any{"reason": "msf unlocked"})
	app.LogInfo("app/app.go:241", "Setup 服务初始化成功", nil)
	app.LogInfo("app/app.go:246", "更新服务初始化成功", nil)
	if err := os.WriteFile(filepath.Join(dataDir, "msf.pid"), []byte(fmt.Sprint(os.Getpid())), 0644); err != nil {
		return err
	}
	defer os.Remove(filepath.Join(dataDir, "msf.pid"))

	if !resetCompleted {
		go func() {
			restoreCtx, cancel := context.WithTimeout(app.BackgroundContext(), 60*time.Second)
			defer cancel()
			report := app.RestoreConfiguredRuntime(restoreCtx)
			if len(report.Errors) > 0 {
				app.LogError("app/app.go:298", "启动恢复完成但存在错误", map[string]any{"errors": report.Errors})
				log.Printf("runtime restore completed with errors: %v", report.Errors)
			}
		}()
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", host, port),
		Handler:           app.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app.LogInfo("update/scheduler.go:51", "更新调度器已启动", map[string]any{"interval": 86400, "auto_download": false})
	app.LogInfo("componentupdate/scheduler.go:54", "组件更新调度器已启动", nil)
	app.LogInfo("app/app.go:372", "HTTP 服务器启动", map[string]any{"addr": fmt.Sprintf("%s:%d", host, port)})
	log.Printf("msf %s listening on http://%s:%d data=%s", version, host, port, dataDir)
	return serveWithGracefulShutdown(ctx, app, srv, srv.ListenAndServe)
}

func serveWithGracefulShutdown(sigCtx context.Context, app *server.App, srv *http.Server, serveFn func() error) error {
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-sigCtx.Done()
		app.SignalShutdown()
		httpCtx, cancelHTTP := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(httpCtx)
		cancelHTTP()
		rtCtx, cancelRT := context.WithTimeout(context.Background(), 18*time.Second)
		_ = app.ShutdownRuntime(rtCtx)
		cancelRT()
	}()
	err := serveFn()
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

func serverOptions(dataDir string) server.Options {
	return server.Options{
		DataDir:               dataDir,
		Version:               version,
		RequestProcessRestart: reexecCurrentProcess,
		Build: server.BuildInfo{
			Commit:       buildCommit,
			Tag:          buildTag,
			TagCommit:    buildTagCommit,
			SourceCommit: buildSourceCommit,
			Dirty:        buildDirty,
			BuildTime:    buildTime,
		},
	}
}

func defaultDataDir() string {
	if v := os.Getenv("MSF_DATA_DIR"); v != "" {
		return v
	}
	if os.Geteuid() == 0 {
		return "/opt/msf"
	}
	return "./data"
}

func runCloudflareRedirectCLI(args []string) error {
	dataDir := defaultCloudflareRedirectDataDir()
	action := "status"
	actionSet := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			printCloudflareRedirectUsage()
			return nil
		case arg == "-c" || arg == "--config":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a value", arg)
			}
			dataDir = args[i+1]
			i++
		case strings.HasPrefix(arg, "--config="):
			dataDir = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-c="):
			dataDir = strings.TrimPrefix(arg, "-c=")
		case strings.HasPrefix(arg, "-"):
			return fmt.Errorf("unknown cloudflare-redirect option %q", arg)
		default:
			if actionSet {
				return fmt.Errorf("unexpected cloudflare-redirect argument %q", arg)
			}
			action = arg
			actionSet = true
		}
	}
	return cloudflareredirect.Command(context.Background(), dataDir, action, nil)
}

func printCloudflareRedirectUsage() {
	fmt.Print(`Usage:
  msf cloudflare-redirect start
  msf cloudflare-redirect stop
  msf cloudflare-redirect scan
  msf cloudflare-redirect apply
  msf cloudflare-redirect status

Options:
  -c, --config PATH   Override the MSF data directory when auto-discovery is not enough.

Notes:
  The command auto-discovers the MSF data directory from MSF_DATA_DIR, Unraid config,
  systemd service config, and common install paths.
`)
}

func defaultCloudflareRedirectDataDir() string {
	candidates := installedDataDirCandidates("msf")
	for _, candidate := range candidates {
		if looksLikeMSFDataDir(candidate) {
			return candidate
		}
	}
	return defaultDataDir()
}

func discoverInstalledDataDir(serviceName string) (string, error) {
	for _, candidate := range installedDataDirCandidates(serviceName) {
		if fileExists(filepath.Join(candidate, "database", "msf.db")) {
			return candidate, nil
		}
	}
	return "", errors.New("MSF installation database was not found; make sure MSF is installed on this machine")
}

func resolveInstalledDataDirOrDefault(configDir string, configExplicit bool, serviceName string) string {
	if configExplicit {
		return configDir
	}
	if discovered, err := discoverInstalledDataDir(serviceName); err == nil {
		return discovered
	}
	return configDir
}

func installedDataDirCandidates(serviceName string) []string {
	if serviceName == "" {
		serviceName = "msf"
	}
	candidates := []string{
		os.Getenv("MSF_DATA_DIR"),
		dataDirFromUnraidConfig(),
		dataDirFromSystemdService(serviceName),
		"/Library/Application Support/MSF",
		"/var/apps/msf/var",
		"/mnt/user/appdata/msf",
		"/opt/msf",
		"/.msf",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".msf"))
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates,
			filepath.Join(cwd, ".msf"),
			filepath.Join(cwd, "msf-data"),
			filepath.Join(cwd, "data"),
		)
	}
	candidates = append(candidates, defaultDataDir())
	seen := map[string]bool{}
	unique := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		clean := filepath.Clean(candidate)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		unique = append(unique, clean)
	}
	return unique
}

func looksLikeMSFDataDir(path string) bool {
	for _, rel := range []string{
		"configs/cloudflare-redirect/cfyouxuan.yaml",
		"configs/mosdns/config.yaml",
		"configs/app.yaml",
		"database/msf.db",
		"msf.pid",
	} {
		if fileExists(filepath.Join(path, rel)) {
			return true
		}
	}
	return false
}

func dataDirFromUnraidConfig() string {
	b, err := os.ReadFile("/boot/config/plugins/msf/msf.cfg")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || key != "DATA_DIR" {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), `"'`)
	}
	return ""
}

func dataDirFromSystemdService(service string) string {
	path := filepath.Join(systemdServiceDir, service+".service")
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Environment=MSF_DATA_DIR=") {
			return strings.Trim(strings.TrimPrefix(line, "Environment=MSF_DATA_DIR="), `"'`)
		}
		if strings.HasPrefix(line, "ExecStart=") {
			if dataDir := dataDirFromExecStart(line); dataDir != "" {
				return dataDir
			}
		}
	}
	return ""
}

func dataDirFromExecStart(line string) string {
	return argFromExecStart(line, "--config", "-c")
}

func hostFromSystemdService(service string) string {
	for _, line := range systemdServiceLines(service) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ExecStart=") {
			return argFromExecStart(line, "--host")
		}
	}
	return ""
}

func portFromSystemdService(service string) int {
	for _, line := range systemdServiceLines(service) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		portText := argFromExecStart(line, "--port", "-p")
		if portText == "" {
			return 0
		}
		port, _ := strconv.Atoi(portText)
		return port
	}
	return 0
}

func systemdServiceLines(service string) []string {
	path := filepath.Join(systemdServiceDir, service+".service")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

func argFromExecStart(line string, names ...string) string {
	fields := strings.Fields(strings.TrimPrefix(line, "ExecStart="))
	for i, field := range fields {
		for _, name := range names {
			if field == name {
				if i+1 < len(fields) {
					return strings.Trim(fields[i+1], `"'`)
				}
				return ""
			}
			if strings.HasPrefix(field, name+"=") {
				return strings.Trim(strings.TrimPrefix(field, name+"="), `"'`)
			}
		}
	}
	return ""
}

func runtimePIDFile(dataDir string) string {
	return filepath.Join(dataDir, "msf.pid")
}

func stopRuntime(dataDir string, wait bool, timeout time.Duration, force bool) error {
	pidFile := runtimePIDFile(dataDir)
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return errors.New("msf is not running")
	}
	pid, _ := strconv.Atoi(stringTrim(string(b)))
	if pid <= 0 {
		return errors.New("invalid pid file")
	}
	if !processAlive(pid) {
		removeRuntimePIDFiles(dataDir)
		return errors.New("stale pid file found")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if !wait {
		fmt.Printf("sent stop signal to msf pid=%d\n", pid)
		return nil
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			if force {
				_ = proc.Signal(syscall.SIGKILL)
				break
			}
			return fmt.Errorf("timed out waiting for msf pid=%d to stop", pid)
		}
		time.Sleep(200 * time.Millisecond)
	}
	removeRuntimePIDFiles(dataDir)
	fmt.Printf("msf stopped pid=%d\n", pid)
	return nil
}

func printStatus(dataDir, serviceName string) error {
	fmt.Printf("msf %s\n", version)
	fmt.Printf("data: %s\n", dataDir)
	pid := runtimePID(dataDir)
	running := pid > 0 && processAlive(pid)
	if running {
		fmt.Printf("app: running pid=%d\n", pid)
	} else {
		fmt.Println("app: stopped")
	}
	if systemdUnitExists(serviceName) {
		fmt.Printf("systemd: %s\n", strings.TrimSpace(commandOutput("systemctl", "is-active", serviceName)))
	}
	app, err := server.New(serverOptions(dataDir))
	if err == nil {
		defer app.Close()
		fmt.Printf("proxy_core: %s\n", app.ActiveProxyCoreName())
		for _, st := range app.Services.ListAll() {
			fmt.Printf("%s: %s\n", st.Name, formatCLIServiceState(st))
		}
	}
	if !running && !strings.Contains(commandOutput("systemctl", "is-active", serviceName), "active") {
		return errors.New("msf is not running")
	}
	return nil
}

func formatCLIServiceState(st server.ServiceStatus) string {
	if st.Status == "starting" && st.PID > 0 {
		return fmt.Sprintf("starting pid=%d", st.PID)
	}
	if st.Running {
		return fmt.Sprintf("running pid=%d", st.PID)
	}
	if !st.Installed {
		return "not-installed"
	}
	return "stopped"
}

func startRuntime(dataDir, host string, port int, serviceName string) error {
	if systemdUnitExists(serviceName) {
		cmd := exec.Command("systemctl", "start", serviceName)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
		fmt.Printf("started %s via systemd\n", serviceName)
		return nil
	}
	if pid := runtimePID(dataDir); pid > 0 && processAlive(pid) {
		fmt.Printf("msf is already running pid=%d\n", pid)
		return nil
	}
	removeRuntimePIDFiles(dataDir)
	return startDetached(dataDir, host, port)
}

func restartRuntime(dataDir, host string, port int, serviceName string, timeout time.Duration, force bool) error {
	if systemdUnitExists(serviceName) {
		cmd := exec.Command("systemctl", "restart", serviceName)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
		fmt.Printf("restarted %s via systemd\n", serviceName)
		return nil
	}
	_ = stopRuntime(dataDir, true, timeout, force)
	return startDetached(dataDir, host, port)
}

func startDetached(dataDir, host string, port int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0755); err != nil {
		return err
	}
	logPath := filepath.Join(dataDir, "logs", "msf.cli.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "serve", "--config", dataDir, "--host", host, "--port", strconv.Itoa(port))
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	if err := cmd.Process.Release(); err != nil {
		_ = logFile.Close()
		return err
	}
	fmt.Printf("started msf in background, log=%s\n", logPath)
	return nil
}

func printLogs(dataDir, serviceName, service string, lines int) error {
	if lines <= 0 {
		lines = 100
	}
	service = normalizeCLIService(service)
	paths := cliLogPaths(dataDir, service)
	found := false
	for _, path := range paths {
		if !fileExists(path) {
			continue
		}
		found = true
		fmt.Printf("==> %s <==\n", path)
		for _, line := range tailFile(path, lines) {
			fmt.Println(line)
		}
	}
	if service == "msf" && commandExists("journalctl") && systemdUnitExists(serviceName) {
		fmt.Printf("==> systemd journal (%s) <==\n", serviceName)
		cmd := exec.Command("journalctl", "-u", serviceName, "-n", strconv.Itoa(lines), "--no-pager")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil && !found {
			return err
		}
		return nil
	}
	if !found {
		return fmt.Errorf("no log files found for %s", service)
	}
	return nil
}

func runDoctor(dataDir, serviceName string, asJSON bool) error {
	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		return err
	}
	defer app.Close()
	report := app.RunDoctorReport(context.Background(), serviceName)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Printf("msf doctor\n")
		fmt.Printf("version: %s (%s)\n", report.Version, report.Platform)
		fmt.Printf("data: %s\n", report.DataDir)
		fmt.Printf("mode: %s  web_port: %s  ipv6: %t  root: %t\n", report.ProxyMode, report.WebPort, report.EnableIPv6, report.Root)
		for _, chk := range report.Checks {
			if chk.Detail != "" {
				fmt.Printf("[%-4s] %-22s %s (%s)\n", strings.ToUpper(chk.Status), chk.ID, chk.Summary, chk.Detail)
			} else {
				fmt.Printf("[%-4s] %-22s %s\n", strings.ToUpper(chk.Status), chk.ID, chk.Summary)
			}
		}
		fmt.Printf("summary: ok=%t fail=%d warn=%d\n", report.OK, report.FailCount, report.WarnCount)
	}
	if !report.OK {
		return fmt.Errorf("msf doctor detected %d failed check(s)", report.FailCount)
	}
	return nil
}

type uninstallOptions struct {
	Prefix          string
	DataDir         string
	DataDirExplicit bool
	ServiceName     string
	Purge           bool
	Yes             bool
	KeepData        bool
	Timeout         time.Duration
}

func uninstallRuntime(opts uninstallOptions) error {
	if server.IsDockerRuntime() {
		return errors.New("Docker / Compose installs must be removed from Docker, Compose, or your container manager; remove the container and its volume there")
	}
	if isUnraidRuntime() {
		return errors.New("on Unraid, remove msf from the WebGUI plugin page; application data is kept under /mnt/user/appdata/msf")
	}
	if isFnOSFPKRuntime() {
		return errors.New("fnOS FPK installs must be removed from fnOS / 飞牛应用中心 or the FPK package manager")
	}
	if currentEUID() != 0 {
		return errors.New("uninstall must be run as root")
	}
	if opts.Prefix == "" {
		opts.Prefix = "/usr/local"
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	opts.DataDir = resolveUninstallDataDir(opts)
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	purge, err := resolveUninstallPurge(opts)
	if err != nil {
		return err
	}

	_ = stopOwnedRuntimeProcesses(opts.DataDir, opts.Timeout)
	_ = stopRuntime(opts.DataDir, true, opts.Timeout, true)
	servicePath := filepath.Join(systemdServiceDir, opts.ServiceName+".service")
	if commandExists("systemctl") && fileExists(servicePath) {
		_ = runQuiet("systemctl", "stop", opts.ServiceName)
		_ = runQuiet("systemctl", "disable", opts.ServiceName)
		if err := os.Remove(servicePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = runQuiet("systemctl", "daemon-reload")
		_ = runQuiet("systemctl", "reset-failed", opts.ServiceName)
	} else {
		_ = stopRuntime(opts.DataDir, true, opts.Timeout, true)
	}
	_ = stopOwnedRuntimeProcesses(opts.DataDir, opts.Timeout)
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = server.CleanupManagedLinuxNetworkWithDataDir(cleanupCtx, opts.DataDir)
	cleanupCancel()

	binDest := filepath.Join(opts.Prefix, "bin", "msf")
	if err := os.Remove(binDest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if purge {
		if err := safeRemoveAll(opts.DataDir); err != nil {
			return err
		}
		fmt.Printf("removed msf binary, service, and data directory: %s\n", opts.DataDir)
		return nil
	}
	fmt.Printf("removed msf binary and service\n")
	fmt.Printf("kept data directory: %s\n", opts.DataDir)
	return nil
}

func resolveUninstallDataDir(opts uninstallOptions) string {
	if opts.DataDirExplicit && strings.TrimSpace(opts.DataDir) != "" {
		return opts.DataDir
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	if dataDir := dataDirFromSystemdService(opts.ServiceName); strings.TrimSpace(dataDir) != "" {
		return dataDir
	}
	if strings.TrimSpace(opts.DataDir) != "" {
		return opts.DataDir
	}
	return defaultDataDir()
}

func resolveUninstallPurge(opts uninstallOptions) (bool, error) {
	if opts.Purge && opts.KeepData {
		return false, errors.New("--purge and --keep-data cannot be used together")
	}
	if opts.KeepData {
		return false, nil
	}
	if opts.Purge {
		if opts.Yes {
			return true, nil
		}
		if !uninstallInputIsTerminal() {
			return false, errors.New("refusing to purge data directory in non-interactive mode without --yes")
		}
		return confirmRemoveDataDir(opts.DataDir)
	}
	if !uninstallInputIsTerminal() {
		fmt.Fprintf(uninstallStdout, "non-interactive uninstall: keeping data directory %s; pass --purge --yes to remove it\n", opts.DataDir)
		return false, nil
	}
	return confirmRemoveDataDir(opts.DataDir)
}

func confirmRemoveDataDir(dataDir string) (bool, error) {
	fmt.Fprintf(uninstallStdout, "Remove MSF data directory %s? This deletes configs, database, logs, components, and zashboard. [y/N]: ", dataDir)
	line, err := bufio.NewReader(uninstallStdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func defaultInputIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func stopOwnedRuntimeProcesses(dataDir string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var errs []string
	for _, spec := range ownedRuntimeSpecs(dataDir) {
		if err := stopPIDFileProcess(spec.Name, spec.PIDFile, timeout); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for _, proc := range ownedComponentProcesses(dataDir) {
		if err := terminateProcess(proc.PID, timeout); err != nil {
			errs = append(errs, fmt.Sprintf("%s pid=%d: %v", proc.Name, proc.PID, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

type ownedRuntimeSpec struct {
	Name    string
	PIDFile string
}

func ownedRuntimeSpecs(dataDir string) []ownedRuntimeSpec {
	return []ownedRuntimeSpec{
		{Name: "mihomo", PIDFile: filepath.Join(dataDir, "data", "mihomo.pid")},
		{Name: "mosdns", PIDFile: filepath.Join(dataDir, "data", "mosdns.pid")},
		{Name: "cloudflare-redirect", PIDFile: filepath.Join(dataDir, "data", "cloudflare-redirect", "cloudflare-redirect.pid")},
	}
}

func stopPIDFileProcess(name, pidFile string, timeout time.Duration) error {
	pid := readIntFile(pidFile)
	if pid <= 0 {
		_ = os.Remove(pidFile)
		return nil
	}
	if !processAlive(pid) {
		_ = os.Remove(pidFile)
		return nil
	}
	if err := terminateProcess(pid, timeout); err != nil {
		return fmt.Errorf("%s pid=%d: %w", name, pid, err)
	}
	_ = os.Remove(pidFile)
	return nil
}

type ownedProcess struct {
	Name string
	PID  int
	Exe  string
}

func ownedComponentProcesses(dataDir string) []ownedProcess {
	if runtime.GOOS != "linux" {
		return nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	roots := []struct {
		Name string
		Dir  string
	}{
		{Name: "mihomo", Dir: filepath.Join(dataDir, "data", "binaries", "mihomo")},
		{Name: "mosdns", Dir: filepath.Join(dataDir, "data", "binaries", "mosdns")},
	}
	var out []ownedProcess
	currentPID := os.Getpid()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == currentPID {
			continue
		}
		exe, err := os.Readlink(filepath.Join(procRoot, entry.Name(), "exe"))
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		for _, root := range roots {
			if pathWithin(exe, root.Dir) {
				out = append(out, ownedProcess{Name: root.Name, PID: pid, Exe: exe})
				break
			}
		}
	}
	return out
}

func terminateProcess(pid int, timeout time.Duration) error {
	if pid <= 0 || !processAlive(pid) {
		return nil
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(timeout)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = syscall.Kill(pid, syscall.SIGKILL)
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if processAlive(pid) {
		return fmt.Errorf("process did not exit")
	}
	return nil
}

func readIntFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(stringTrim(string(b)))
	return n
}

func pathWithin(path, root string) bool {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(root) == "" {
		return false
	}
	pathAbs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	pathClean := filepath.Clean(pathAbs)
	rootClean := filepath.Clean(rootAbs)
	return pathClean == rootClean || strings.HasPrefix(pathClean, rootClean+string(filepath.Separator))
}

type updateOptions struct {
	Repo            string
	URL             string
	SHA256          string
	Prefix          string
	DataDir         string
	DataDirExplicit bool
	Host            string
	HostExplicit    bool
	Port            int
	PortExplicit    bool
	ServiceName     string
}

func updateRuntime(opts updateOptions) error {
	if server.IsDockerRuntime() {
		return errors.New(server.DockerUpdateDisabledReason())
	}
	if isUnraidRuntime() {
		return errors.New("on Unraid, update msf from the WebGUI plugin page instead of the Linux tarball updater")
	}
	if isFnOSFPKRuntime() {
		return errors.New("fnOS FPK installs must be updated from fnOS / 飞牛应用中心 or the FPK package manager; the Linux tarball updater would create a separate /opt/msf install")
	}
	if currentEUID() != 0 {
		return errors.New("update must be run as root")
	}
	opts.DataDir = resolveUpdateDataDir(opts)
	opts.Host = resolveUpdateHost(opts)
	opts.Port = resolveUpdatePort(opts)
	if opts.Repo == "" {
		opts.Repo = defaultGitHubRepo()
	}
	archiveName := selfUpdateArchiveName(runtime.GOOS, runtime.GOARCH)
	if opts.URL == "" {
		opts.URL = "https://github.com/" + opts.Repo + "/releases/latest/download/" + archiveName
	}
	parsedURL, err := url.ParseRequestURI(opts.URL)
	if err != nil {
		return fmt.Errorf("invalid update URL: %w", err)
	}
	if base := filepath.Base(parsedURL.Path); base != "." && base != "/" && base != "" {
		archiveName = base
	}
	tmp, err := os.MkdirTemp("", "msf-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	archivePath := filepath.Join(tmp, archiveName)
	downloadApp, appErr := server.New(serverOptions(opts.DataDir))
	if appErr == nil {
		defer downloadApp.Close()
		effectiveURL := downloadApp.EffectiveDownloadURL(opts.URL)
		if effectiveURL != opts.URL {
			fmt.Printf("downloading %s\n", effectiveURL)
			fmt.Printf("source URL: %s\n", opts.URL)
		} else {
			fmt.Printf("downloading %s\n", opts.URL)
		}
		if err := downloadApp.DownloadFile(opts.URL, archivePath, nil); err != nil {
			return err
		}
	} else {
		fmt.Printf("downloading %s\n", opts.URL)
		fmt.Printf("warning: failed to load msf download settings, using direct download: %v\n", appErr)
		if err := downloadFile(opts.URL, archivePath); err != nil {
			return err
		}
	}
	expectedSHA256, err := resolveExpectedUpdateSHA256(opts, archiveName, tmp, downloadApp, appErr)
	if err != nil {
		return err
	}
	if err := verifyFileSHA256(archivePath, expectedSHA256); err != nil {
		return err
	}
	if err := extractTarGZ(archivePath, tmp); err != nil {
		return err
	}
	installScript, err := findFile(tmp, "install.sh")
	if err != nil {
		return err
	}
	args := []string{installScript, "--prefix", opts.Prefix, "--data-dir", opts.DataDir, "--service-name", opts.ServiceName}
	if strings.TrimSpace(opts.Host) != "" {
		args = append(args, "--host", opts.Host)
	}
	if opts.Port > 0 {
		args = append(args, "--port", strconv.Itoa(opts.Port))
	}
	cmd := exec.Command("sh", args...)
	cmd.Dir = filepath.Dir(installScript)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	fmt.Printf("running installer from %s\n", filepath.Dir(installScript))
	return cmd.Run()
}

func resolveUpdateDataDir(opts updateOptions) string {
	if opts.DataDirExplicit && strings.TrimSpace(opts.DataDir) != "" {
		return opts.DataDir
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	if dataDir := dataDirFromSystemdService(opts.ServiceName); strings.TrimSpace(dataDir) != "" {
		return dataDir
	}
	if strings.TrimSpace(opts.DataDir) != "" {
		return opts.DataDir
	}
	return defaultDataDir()
}

func resolveUpdateHost(opts updateOptions) string {
	if opts.HostExplicit && strings.TrimSpace(opts.Host) != "" {
		return opts.Host
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	if host := hostFromSystemdService(opts.ServiceName); strings.TrimSpace(host) != "" {
		return host
	}
	if strings.TrimSpace(opts.Host) != "" {
		return opts.Host
	}
	return "0.0.0.0"
}

func resolveUpdatePort(opts updateOptions) int {
	if opts.PortExplicit && opts.Port > 0 {
		return opts.Port
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	if port := portFromSystemdService(opts.ServiceName); port > 0 {
		return port
	}
	if opts.Port > 0 {
		return opts.Port
	}
	return 7777
}

type serviceOptions struct {
	Prefix      string
	DataDir     string
	Host        string
	Port        int
	ServiceName string
}

func serviceCommand(action string, opts serviceOptions) error {
	if server.IsDockerRuntime() && (action == "install" || action == "uninstall" || action == "remove") {
		return errors.New("Docker containers do not use systemd service install/uninstall; update or remove the container instead")
	}
	if isFnOSFPKRuntime() && (action == "install" || action == "uninstall" || action == "remove") {
		return errors.New("fnOS FPK installs must be managed from fnOS / 飞牛应用中心 or the FPK package manager")
	}
	switch action {
	case "install":
		return installSystemdService(opts)
	case "uninstall", "remove":
		return removeSystemdService(opts.ServiceName)
	case "status":
		if !systemdUnitExists(opts.ServiceName) {
			return fmt.Errorf("systemd service %s is not installed", opts.ServiceName)
		}
		cmd := exec.Command("systemctl", "status", opts.ServiceName, "--no-pager")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	default:
		return errors.New("usage: msf service install|uninstall|status")
	}
}

// systemdNFTCleanupExec returns the ExecStopPost directive that removes only
// msf-owned nftables and exact table-100 policy rule priorities on every stop
// path, preferring the msf binary's network-cleanup command and falling back to
// exact pref matching if the binary has already been removed.
func systemdNFTCleanupExec(binDest, dataDir string) string {
	return fmt.Sprintf("# delete only msf-owned nftables and exact table-100 policy rules on every stop path\n"+
		"ExecStopPost=-/bin/sh -c 'if [ -x %q ]; then %q network-cleanup --config %q; else nft delete table inet msf 2>/dev/null || true; for p in $(ip -N rule show 2>/dev/null | awk \"\\$2==\\\"from\\\"&&\\$3==\\\"all\\\"&&\\$4==\\\"fwmark\\\"&&(\\$5==\\\"0x1\\\"||\\$5==\\\"1\\\")&&(\\$6==\\\"lookup\\\"||\\$6==\\\"table\\\")&&\\$7==\\\"100\\\"{sub(/:$/ ,\\\"\\\",\\$1);print \\$1}\"); do ip rule del pref \"$p\" 2>/dev/null || true; done; for p in $(ip -6 -N rule show 2>/dev/null | awk \"\\$2==\\\"from\\\"&&\\$3==\\\"all\\\"&&\\$4==\\\"fwmark\\\"&&(\\$5==\\\"0x1\\\"||\\$5==\\\"1\\\")&&(\\$6==\\\"lookup\\\"||\\$6==\\\"table\\\")&&\\$7==\\\"100\\\"{sub(/:$/ ,\\\"\\\",\\$1);print \\$1}\"); do ip -6 rule del pref \"$p\" 2>/dev/null || true; done; ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true; ip -6 route del local ::/0 dev lo table 100 2>/dev/null || true; fi'\n",
		binDest, binDest, dataDir)
}

func installSystemdService(opts serviceOptions) error {
	if currentEUID() != 0 {
		return errors.New("service install must be run as root")
	}
	if isUnraidRuntime() {
		return errors.New("on Unraid, use /etc/rc.d/rc.msf and the WebGUI plugin page instead of systemd service install")
	}
	if isFnOSFPKRuntime() {
		return errors.New("on fnOS FPK installs, manage msf from fnOS / 飞牛应用中心 or the FPK package manager")
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "msf"
	}
	binDest := filepath.Join(opts.Prefix, "bin", "msf")
	if !fileExists(binDest) {
		if exe, err := os.Executable(); err == nil {
			binDest = exe
		}
	}
	if err := os.MkdirAll(opts.DataDir, 0755); err != nil {
		return err
	}
	servicePath := filepath.Join(systemdServiceDir, opts.ServiceName+".service")
	body := fmt.Sprintf(`[Unit]
Description=msf service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
KillMode=mixed
User=root
WorkingDirectory=%s
Environment=PATH=/usr/sbin:/sbin:/usr/bin:/bin
Environment=MSF_DATA_DIR=%s
ExecStart=%q serve --config %q --host %s --port %d
`+systemdNFTCleanupExec(binDest, opts.DataDir)+`Restart=on-failure
RestartSec=2
TimeoutStopSec=30
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, opts.DataDir, opts.DataDir, binDest, opts.DataDir, opts.Host, opts.Port)
	tmpFile, err := os.CreateTemp(filepath.Dir(servicePath), "."+opts.ServiceName+".service.new-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.WriteString(body); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Chmod(0644); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, servicePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := runVisible("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runVisible("systemctl", "enable", opts.ServiceName); err != nil {
		return err
	}
	fmt.Printf("installed systemd service: %s\n", opts.ServiceName)
	return nil
}

func selfUpdateArchiveName(goos, goarch string) string {
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	return fmt.Sprintf("msf-%s-%s.tar.gz", goos, goarch)
}

func removeSystemdService(serviceName string) error {
	if currentEUID() != 0 {
		return errors.New("service uninstall must be run as root")
	}
	if isUnraidRuntime() {
		return errors.New("on Unraid, remove msf from the WebGUI plugin page instead of systemd service uninstall")
	}
	if isFnOSFPKRuntime() {
		return errors.New("on fnOS FPK installs, remove msf from fnOS / 飞牛应用中心 or the FPK package manager")
	}
	servicePath := filepath.Join(systemdServiceDir, serviceName+".service")
	_ = runQuiet("systemctl", "stop", serviceName)
	_ = runQuiet("systemctl", "disable", serviceName)
	if err := os.Remove(servicePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = runQuiet("systemctl", "daemon-reload")
	fmt.Printf("removed systemd service: %s\n", serviceName)
	return nil
}

func licenseCommand(action string) error {
	switch action {
	case "status", "":
		fmt.Println("license: free/unlocked")
		return nil
	case "fingerprint":
		host, _ := os.Hostname()
		sum := sha256.Sum256([]byte(host + "|" + defaultDataDir()))
		fmt.Println(hex.EncodeToString(sum[:]))
		return nil
	case "activate", "deactivate", "bind", "unbind", "info":
		fmt.Println("license: free/unlocked; commercial license commands are not required in msf")
		return nil
	default:
		return errors.New("usage: msf license status|fingerprint")
	}
}

func removeRuntimePIDFiles(dataDir string) {
	_ = os.Remove(filepath.Join(dataDir, "msf.pid"))
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func runQuiet(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}

func safeRemoveAll(path string) error {
	clean := filepath.Clean(path)
	switch clean {
	case "", ".", "/", "/opt", "/usr", "/usr/local", "/mnt", "/mnt/user", "/mnt/cache":
		return fmt.Errorf("refusing to purge unsafe data directory: %s", path)
	}
	return os.RemoveAll(clean)
}

func runtimePID(dataDir string) int {
	b, err := os.ReadFile(runtimePIDFile(dataDir))
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(stringTrim(string(b)))
	return pid
}

func systemdUnitExists(serviceName string) bool {
	return commandExists("systemctl") && fileExists(filepath.Join(systemdServiceDir, serviceName+".service"))
}

func commandOutput(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out))
	}
	return strings.TrimSpace(string(out))
}

func readPIDFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(stringTrim(string(b)))
	return pid
}

func liveRuntimePIDs(dataDir string) []string {
	var alive []string
	if pid := runtimePID(dataDir); pid > 0 && processAlive(pid) {
		alive = append(alive, fmt.Sprintf("msf(%d)", pid))
	}
	for _, svc := range []string{"mosdns", "mihomo", "singbox"} {
		pid := readPIDFile(filepath.Join(dataDir, "data", svc+".pid"))
		if pid > 0 && processAlive(pid) {
			alive = append(alive, fmt.Sprintf("%s(%d)", svc, pid))
		}
	}
	return alive
}

func switchCoreCLI(dataDir, target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "sing-box" {
		target = "singbox"
	}
	if target != "mihomo" && target != "singbox" {
		return fmt.Errorf("invalid proxy core %q (expected mihomo or singbox)", target)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	autoInstall := false
	req := server.SwitchProxyCoreRequest{Target: target, AutoInstall: &autoInstall}

	// Prefer delegating to the running MSF supervisor over its local Unix Domain
	// Socket so child processes remain supervised by the active ServiceManager.
	res, err := server.RequestLocalProxyCoreSwitch(ctx, dataDir, req)
	if err == nil {
		fmt.Printf("switched: %s -> %s (switched=%t mode=%s groups=%d duration=%dms via=daemon)\n",
			res.PreviousCore, res.ActiveCore, res.Switched, res.ReplayedMode, len(res.ReplayedGroups), res.DurationMs)
		return nil
	}
	if !errors.Is(err, server.ErrLocalControlUnavailable) {
		return err
	}

	// If any runtime process is alive without a reachable control socket, refuse
	// to spawn unsupervised child processes or corrupt live supervision state.
	if alive := liveRuntimePIDs(dataDir); len(alive) > 0 {
		return fmt.Errorf("refusing unsupervised switch-core: active process(es) %s running without reachable local control socket; stop or restart msf service first", strings.Join(alive, ", "))
	}

	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		return err
	}
	defer app.Close()
	req.OfflineOnly = true
	res, err = app.SwitchProxyCore(ctx, req)
	if err != nil {
		return err
	}
	fmt.Printf("switched: %s -> %s (switched=%t offline=true duration=%dms)\n",
		res.PreviousCore, res.ActiveCore, res.Switched, res.DurationMs)
	return nil
}

func normalizeCLIService(service string) string {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "", "app", "msf", "web", "server":
		return "msf"
	case "singbox", "sing-box":
		return "singbox"
	case "proxy", "clash":
		return "proxy"
	default:
		return strings.ToLower(strings.TrimSpace(service))
	}
}

func cliLogPaths(dataDir, service string) []string {
	norm := normalizeCLIService(service)
	if norm == "proxy" {
		norm = "mihomo"
		if app, err := server.New(serverOptions(dataDir)); err == nil {
			if core := app.ActiveProxyCoreName(); core == "singbox" {
				norm = "singbox"
			}
			app.Close()
		}
	}
	switch norm {
	case "mosdns":
		return []string{
			filepath.Join(dataDir, "logs", "mosdns.out.log"),
			filepath.Join(dataDir, "logs", "mosdns.err.log"),
			filepath.Join(dataDir, "logs", "mosdns.log"),
			filepath.Join(dataDir, "configs", "logs", "mosdns.log"),
		}
	case "singbox":
		return []string{
			filepath.Join(dataDir, "logs", "singbox.out.log"),
			filepath.Join(dataDir, "logs", "singbox.err.log"),
		}
	case "mihomo":
		return []string{
			filepath.Join(dataDir, "logs", "mihomo.out.log"),
			filepath.Join(dataDir, "logs", "mihomo.err.log"),
			filepath.Join(dataDir, "logs", "mihomo.log"),
		}
	default:
		return []string{
			filepath.Join(dataDir, "logs", "msf.log"),
			filepath.Join(dataDir, "logs", "msf.unraid.log"),
			filepath.Join(dataDir, "logs", "msf.cli.log"),
		}
	}
}

func tailFile(path string, n int) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func portStatus(port string) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 500*time.Millisecond)
	if err != nil {
		return "closed"
	}
	_ = conn.Close()
	return "open"
}

func downloadFile(rawURL, dest string) error {
	client := &http.Client{Timeout: 5 * time.Minute}
	res, err := client.Get(rawURL)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("download failed: HTTP %d", res.StatusCode)
	}
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, res.Body)
	return err
}

func extractTarGZ(archivePath, dest string) error {
	const (
		maxEntryBytes   int64 = 256 << 20
		maxArchiveBytes int64 = 512 << 20
	)
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	base, _ := filepath.Abs(dest)
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.Clean(hdr.Name))
		abs, _ := filepath.Abs(target)
		if abs != base && !strings.HasPrefix(abs, base+string(filepath.Separator)) {
			return fmt.Errorf("archive path escapes destination: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(abs, os.FileMode(hdr.Mode).Perm()); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
				return err
			}
			out, err := os.OpenFile(abs, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return err
			}
			remaining := maxArchiveBytes - totalBytes
			if remaining > maxEntryBytes {
				remaining = maxEntryBytes
			}
			n, err := io.Copy(out, io.LimitReader(tr, remaining+1))
			closeErr := out.Close()
			if err != nil {
				_ = os.Remove(abs)
				return err
			}
			if closeErr != nil {
				_ = os.Remove(abs)
				return closeErr
			}
			if n > remaining {
				_ = os.Remove(abs)
				return fmt.Errorf("archive entry %q exceeds maximum allowed size", hdr.Name)
			}
			totalBytes += n
		default:
			return fmt.Errorf("archive contains unsupported non-regular entry: %s", hdr.Name)
		}
	}
}

func parseGitHubReleaseDownloadURL(rawURL string) (repo string, tag string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "github.com" && host != "www.github.com" {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) >= 6 && parts[2] == "releases" && parts[3] == "latest" && parts[4] == "download" {
		return parts[0] + "/" + parts[1], "", true
	}
	if len(parts) >= 6 && parts[2] == "releases" && parts[3] == "download" {
		return parts[0] + "/" + parts[1], parts[4], true
	}
	return "", "", false
}

func resolveExpectedUpdateSHA256(opts updateOptions, archiveName, tmpDir string, downloadApp *server.App, appErr error) (string, error) {
	if raw := strings.TrimSpace(opts.SHA256); raw != "" {
		return parseSHA256Digest(raw)
	}
	// Trust boundary: for GitHub release downloads, ONLY trust the official
	// GitHub Release API assets[].digest (queried directly, never rewritten
	// through an untrusted mirror accelerator) so a compromised mirror cannot
	// forge both the tarball and its .sha256 sidecar.
	if urlRepo, urlTag, isGH := parseGitHubReleaseDownloadURL(opts.URL); isGH {
		repo := strings.TrimSpace(urlRepo)
		if repo == "" {
			repo = strings.TrimSpace(opts.Repo)
		}
		digest, err := fetchGitHubReleaseAssetSHA256(repo, urlTag, archiveName, downloadApp, appErr)
		if err != nil {
			return "", fmt.Errorf("cannot verify GitHub release sha256 digest for %s (pass --sha256 to override): %w", archiveName, err)
		}
		return digest, nil
	}
	// Explicit non-GitHub custom URL: fetch direct un-mirrored sidecar checksum.
	sidecarURL := opts.URL + ".sha256"
	sidecarPath := filepath.Join(tmpDir, archiveName+".sha256")
	if err := downloadFile(sidecarURL, sidecarPath); err == nil {
		if raw, readErr := os.ReadFile(sidecarPath); readErr == nil {
			if digest, parseErr := parseSHA256Digest(string(raw)); parseErr == nil {
				return digest, nil
			}
		}
	}
	if strings.TrimSpace(opts.Repo) != "" {
		if digest, err := fetchGitHubReleaseAssetSHA256(opts.Repo, "", archiveName, downloadApp, appErr); err == nil {
			return digest, nil
		}
	}
	return "", fmt.Errorf("cannot verify update archive sha256 checksum: sidecar %s unavailable and no --sha256 provided", sidecarURL)
}

func parseSHA256Digest(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if fields := strings.Fields(text); len(fields) > 0 {
		text = fields[0]
	}
	text = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(text)), "sha256:")
	if len(text) != 64 {
		return "", fmt.Errorf("invalid sha256 digest %q", raw)
	}
	if _, err := hex.DecodeString(text); err != nil {
		return "", fmt.Errorf("invalid sha256 digest %q: %w", raw, err)
	}
	return text, nil
}

func fetchGitHubReleaseAssetSHA256(repo, tag, assetName string, downloadApp *server.App, appErr error) (string, error) {
	apiBase := strings.TrimRight(strings.TrimSpace(githubReleaseAPIBase), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	endpoint := apiBase + "/repos/" + strings.Trim(repo, "/") + "/releases/latest"
	if strings.TrimSpace(tag) != "" {
		endpoint = apiBase + "/repos/" + strings.Trim(repo, "/") + "/releases/tags/" + url.PathEscape(strings.TrimSpace(tag))
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "msf-updater")
	client := &http.Client{Timeout: 15 * time.Second}
	if appErr == nil && downloadApp != nil {
		var cleanup func()
		client, cleanup = downloadApp.DirectGitHubAPIHTTPClient(15 * time.Second)
		defer cleanup()
		if tok := downloadApp.SavedGitHubToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("github release api returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return "", err
	}
	for _, asset := range payload.Assets {
		if asset.Name == assetName && strings.TrimSpace(asset.Digest) != "" {
			return parseSHA256Digest(asset.Digest)
		}
	}
	return "", fmt.Errorf("release metadata does not provide sha256 digest for %s", assetName)
}

func verifyFileSHA256(path, expectedHex string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expectedHex) {
		return fmt.Errorf("update archive sha256 checksum mismatch: got %s, want %s", actual, expectedHex)
	}
	return nil
}

func findFile(root, name string) (string, error) {
	var found string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return err
		}
		if !d.IsDir() && d.Name() == name {
			found = path
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if found == "" {
		return "", fmt.Errorf("%s not found under %s", name, root)
	}
	return found, nil
}

func runVisible(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func defaultGitHubRepo() string {
	if v := strings.TrimSpace(os.Getenv("MSF_GITHUB_REPO")); v != "" {
		return v
	}
	if v := strings.TrimSpace(defaultGitHubRepoSlug); v != "" {
		return v
	}
	return "scoltzero/msf"
}

func isUnraidRuntime() bool {
	if fileExists("/etc/unraid-version") || fileExists("/usr/local/sbin/emhttp") || fileExists("/boot/config/plugins") {
		return true
	}
	if strings.Contains(strings.ToLower(os.Getenv("UNRAID_VERSION")), "unraid") {
		return true
	}
	return false
}

func isFnOSFPKRuntime() bool {
	for _, key := range []string{"MSF_RUNTIME", "MSF_PACKAGE_RUNTIME", "MSF_PACKAGE_TYPE", "FNOS_RUNTIME", "FNOS_PACKAGE_TYPE"} {
		value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if value == "fnos" || value == "fpk" || value == "fnos-fpk" || strings.Contains(value, "fnos") || strings.Contains(value, "fpk") {
			return true
		}
	}
	return fileExists("/etc/fnos-release") ||
		fileExists("/etc/feiniu-release") ||
		fileExists("/etc/fnOS-release") ||
		fileExists("/usr/local/fnos") ||
		fileExists("/var/packages/msf")
}

func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if proc.Signal(syscall.Signal(0)) != nil {
		return false
	}
	if runtime.GOOS == "linux" && processZombie(pid) {
		return false
	}
	return true
}

func processZombie(pid int) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(b))
	return len(fields) > 2 && fields[2] == "Z"
}

func stringTrim(s string) string {
	for len(s) > 0 && (s[0] == '\n' || s[0] == '\r' || s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 {
		last := s[len(s)-1]
		if last != '\n' && last != '\r' && last != ' ' && last != '\t' {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}
