# mkSandbox. Everything about the sandbox itself lives in launcher/.
{ pkgs }:
let
  errorPrefix = "[ERROR][agent-sandbox.nix]";
  validate = import ./validate.nix {
    pkgs = pkgs;
    errorPrefix = errorPrefix;
  };
  scripts = import ./scripts.nix { pkgs = pkgs; };
  launcherPackage = import ./launcher.nix { pkgs = pkgs; };
  sandboxProxy = import ./proxy.nix { pkgs = pkgs; };
  # Forces --norc --noprofile however bash is reached (SHELL, /bin/sh,
  # direct exec), so the sandboxed process cannot source /etc/bashrc or
  # /etc/profile.
  bashWrapper =
    pkgs.runCommand "bash-norc"
      {
        nativeBuildInputs = [ pkgs.makeBinaryWrapper ];
      }
      # bash
      ''
        mkdir -p $out/bin
        makeBinaryWrapper ${pkgs.bashInteractive}/bin/bash $out/bin/bash \
          --add-flags "--norc" \
          --add-flags "--noprofile"
        ln -s bash $out/bin/sh
      '';

  mkImplicitPackages =
    { allowNix, includeSsh }:
    [
      pkgs.cacert
      bashWrapper
    ]
    ++ (if allowNix then [ pkgs.nix ] else [ ])
    ++ (if includeSsh then [ pkgs.openssh ] else [ ]);

  devOutputs = packages: pkgs.lib.unique (map pkgs.lib.getDev packages);

  mkPkgConfigPathStr =
    packages:
    builtins.concatStringsSep ":" (
      builtins.concatMap (out: [
        "${out}/lib/pkgconfig"
        "${out}/share/pkgconfig"
      ]) (devOutputs packages)
    );

  # One declare_env line per declared variable. toJSON supplies the double
  # quotes the value expands inside, so a value containing spaces stays one
  # word; escapeShellArg carries the fragment through unexpanded until
  # declare_env evals it.
  mkEnvFragment =
    {
      outName,
      env,
      injectedCredentials,
    }:
    pkgs.writeText "${outName}-env" (
      pkgs.lib.concatMapStrings (
        name:
        "declare_env ${pkgs.lib.escapeShellArg name} ${
          pkgs.lib.escapeShellArg (builtins.toJSON env.${name})
        }\n"
      ) (builtins.attrNames env)
      + pkgs.lib.concatMapStrings (
        name:
        "declare_env ${pkgs.lib.escapeShellArg name} ${
          pkgs.lib.escapeShellArg (pkgs.lib.escapeShellArg injectedCredentials.${name}.placeholder)
        }\n"
        + "declare_secret ${pkgs.lib.escapeShellArg name} ${
          pkgs.lib.escapeShellArg (builtins.toJSON injectedCredentials.${name}.secret)
        }\n"
      ) (builtins.attrNames injectedCredentials)
    );

  mkLaunchScript =
    { spec, envFragment }:
    pkgs.replaceVars ../launch.sh {
      bash = "${pkgs.bashInteractive}/bin/bash";
      python = "${pkgs.python3}/bin/python3";
      launcher = "${launcherPackage}";
      spec = "${spec}";
      envFragment = "${envFragment}";
      errorPrefix = errorPrefix;
    };

  # The seqs force the validations at eval time; nothing else does, so
  # without them the errors would only surface when the agent is launched.
  mkWrapper =
    {
      outName,
      launchScript,
      buildSpec,
      legacyArgs,
      allowedHostPorts,
      publishedPorts,
      allowUnixSockets,
      allowHeadlessBrowsers,
      allowGpu,
      allowSsh,
      allowSshAgent,
      allowedSshHosts,
      scanInnerSymlinks,
      optionalRwDirs,
      optionalRwFiles,
      optionalRoDirs,
      optionalRoFiles,
      javaProxyIntegration,
      workspaceDir,
      symlinkScanExcludes,
      proxyRedirects,
      injectedCredentials,
    }:
    builtins.seq (validate.assertNoLegacyArgs legacyArgs) (
      builtins.seq allowedHostPorts (
        builtins.seq publishedPorts (
          builtins.seq allowUnixSockets (
            builtins.seq allowHeadlessBrowsers (
              builtins.seq allowGpu (
                builtins.seq allowSsh (
                  builtins.seq allowSshAgent (
                    builtins.seq allowedSshHosts (
                      builtins.seq scanInnerSymlinks (
                  builtins.seq optionalRwDirs (
                    builtins.seq optionalRwFiles (
                      builtins.seq optionalRoDirs (
                        builtins.seq optionalRoFiles (
                          builtins.seq javaProxyIntegration (
                            builtins.seq workspaceDir (
                              builtins.seq symlinkScanExcludes (
                                builtins.seq proxyRedirects (
                                  builtins.seq injectedCredentials (
                                    pkgs.runCommand outName { meta.mainProgram = outName; } ''
                                      mkdir -p $out/bin
                                      install -m755 ${launchScript} $out/bin/${outName}
                                    ''
                                    // {
                                      buildSpec = buildSpec;
                                    }
                                  )
                                )
                              )
                            )
                          )
                        )
                      )
                    )
                  )
                      )
                    )
                  )
                )
              )
            )
          )
        )
      )
    );
in
{
  pkg,
  binName,
  outName,
  allowedPackages,
  allowNix ? false,
  allowUnixSockets ? false,
  allowHeadlessBrowsers ? [ ],
  allowGpu ? false,
  allowSsh ? false,
  allowSshAgent ? false,
  allowedSshHosts ? [ ],
  scanInnerSymlinks ? true,
  javaProxyIntegration ? false,
  rwDirs ? [ ],
  rwFiles ? [ ],
  roDirs ? [ ],
  roFiles ? [ ],
  optionalRwDirs ? [ ],
  optionalRwFiles ? [ ],
  optionalRoDirs ? [ ],
  optionalRoFiles ? [ ],
  maskedDirs ? [ ],
  maskedFiles ? [ ],
  symlinkScanExcludes ? [ ],
  env ? { },
  workspaceDir ? "$PWD",
  allowedDomains ? null,
  allowedHostPorts ? [ ],
  publishedPorts ? [ ],
  injectedCredentials ? { },
  # Internal, for the test harness: maps "host" to "addr:port" so the proxy
  # dials a local address instead of resolving the original.
  _proxyRedirects ? { },
  # Legacy args: accepted so assertNoLegacyArgs can name them in its error.
  restrictNetwork ? null,
  extraEnv ? null,
  stateDirs ? null,
  stateFiles ? null,
  allowedLocalPorts ? null,
}:
let
  platform = if pkgs.stdenv.hostPlatform.isDarwin then "darwin" else "linux";

  validatedAllowedHostPorts = validate.validateAllowedHostPorts allowedHostPorts;

  validatedPublishedPorts = validate.validatePublishedPorts publishedPorts;

  validatedAllowHeadlessBrowsers = validate.validateAllowHeadlessBrowsers allowHeadlessBrowsers;

  validatedAllowGpu = validate.validateAllowGpu allowGpu;

  validatedAllowSsh = validate.validateAllowSsh allowSsh;

  validatedAllowSshAgent = validate.validateAllowSshAgent {
    allowSshAgent = allowSshAgent;
    env = env;
  };

  validatedAllowedSshHosts = validate.validateAllowedSshHosts {
    allowedSshHosts = allowedSshHosts;
    allowedDomains = allowedDomains;
  };

  validatedScanInnerSymlinks = validate.validateScanInnerSymlinks scanInnerSymlinks;

  validatedOptionalRwDirs = validate.validateOptionalBindList "optionalRwDirs" optionalRwDirs;
  validatedOptionalRwFiles = validate.validateOptionalBindList "optionalRwFiles" optionalRwFiles;
  validatedOptionalRoDirs = validate.validateOptionalBindList "optionalRoDirs" optionalRoDirs;
  validatedOptionalRoFiles = validate.validateOptionalBindList "optionalRoFiles" optionalRoFiles;

  validatedJavaProxyIntegration = validate.validateJavaProxyIntegration {
    javaProxyIntegration = javaProxyIntegration;
    allowedDomains = allowedDomains;
  };

  validatedAllowUnixSockets = validate.validateAllowUnixSockets {
    allowNix = allowNix;
    allowSshAgent = validatedAllowSshAgent;
    allowUnixSockets = allowUnixSockets;
    allowHeadlessBrowsers = validatedAllowHeadlessBrowsers;
  };

  implicitPackages = mkImplicitPackages {
    allowNix = allowNix;
    includeSsh = validatedAllowSsh || validatedAllowSshAgent || validatedAllowedSshHosts != [ ];
  };

  pathStr = pkgs.lib.makeBinPath (allowedPackages ++ implicitPackages);

  pkgConfigPathStr = mkPkgConfigPathStr (allowedPackages ++ implicitPackages);

  closurePathsFile = pkgs.writeClosure (
    allowedPackages
    ++ implicitPackages
    ++ devOutputs (allowedPackages ++ implicitPackages)
    ++ [ pkg ]
    # coreutils supplies the /usr/bin/env symlink target, and is deliberately
    # not in implicitPackages so it does not leak into PATH.
    ++ (if platform == "linux" then [ pkgs.coreutils ] else [ ])
    # sandbox-ssh-connect is invoked via SSH ProxyCommand inside the sandbox, so
    # it belongs in the store closure without being added to PATH.
    ++ (if validatedAllowedSshHosts != [ ] then [ sandboxProxy ] else [ ])
    ++ [ scripts.preEntryScript ]
  );

  validatedWorkspaceDir = validate.validateWorkspaceDir workspaceDir;

  validatedSymlinkScanExcludes = validate.validateSymlinkScanExcludes symlinkScanExcludes;

  validatedProxyRedirects = validate.validateProxyRedirects _proxyRedirects;

  validatedInjectedCredentials = validate.validateInjectedCredentials {
    injectedCredentials = injectedCredentials;
    env = env;
    allowedDomains = allowedDomains;
  };

  sandboxBuildSpec = import ./spec.nix {
    pkgs = pkgs;
    errorPrefix = errorPrefix;
  } {
    platform = platform;
    outName = outName;
    pkg = pkg;
    binName = binName;
    sandboxPath = pathStr;
    pkgConfigPath = pkgConfigPathStr;
    allowNix = allowNix;
    rwDirs = rwDirs;
    rwFiles = rwFiles;
    roDirs = roDirs;
    roFiles = roFiles;
    optionalRwDirs = validatedOptionalRwDirs;
    optionalRwFiles = validatedOptionalRwFiles;
    optionalRoDirs = validatedOptionalRoDirs;
    optionalRoFiles = validatedOptionalRoFiles;
    maskedDirs = maskedDirs;
    maskedFiles = maskedFiles;
    symlinkScanExcludes = validatedSymlinkScanExcludes;
    env = env;
    workspaceDir = validatedWorkspaceDir;
    allowedHostPorts = validatedAllowedHostPorts;
    publishedPorts = validatedPublishedPorts;
    allowUnixSockets = validatedAllowUnixSockets;
    allowHeadlessBrowsers = validatedAllowHeadlessBrowsers;
    allowGpu = validatedAllowGpu;
    allowSsh = validatedAllowSsh;
    allowSshAgent = validatedAllowSshAgent;
    allowedSshHosts = validatedAllowedSshHosts;
    scanInnerSymlinks = validatedScanInnerSymlinks;
    javaProxyIntegration = validatedJavaProxyIntegration;
    closurePathsFile = closurePathsFile;
    preEntryScript = scripts.preEntryScript;
    bashWrapper = bashWrapper;
    sandboxProxy = sandboxProxy;
    allowedDomains = allowedDomains;
    _proxyRedirects = validatedProxyRedirects;
    injectedCredentials = validatedInjectedCredentials;
  };

  envFragment = mkEnvFragment {
    outName = outName;
    env = env;
    injectedCredentials = validatedInjectedCredentials;
  };

  launchScript = mkLaunchScript {
    spec = sandboxBuildSpec;
    envFragment = envFragment;
  };

in
mkWrapper {
  outName = outName;
  launchScript = launchScript;
  buildSpec = sandboxBuildSpec;
  legacyArgs = {
    restrictNetwork = restrictNetwork;
    extraEnv = extraEnv;
    stateDirs = stateDirs;
    stateFiles = stateFiles;
    allowedLocalPorts = allowedLocalPorts;
  };
  allowedHostPorts = validatedAllowedHostPorts;
  publishedPorts = validatedPublishedPorts;
  allowUnixSockets = validatedAllowUnixSockets;
  allowHeadlessBrowsers = validatedAllowHeadlessBrowsers;
  allowGpu = validatedAllowGpu;
  allowSsh = validatedAllowSsh;
  allowSshAgent = validatedAllowSshAgent;
  allowedSshHosts = validatedAllowedSshHosts;
  scanInnerSymlinks = validatedScanInnerSymlinks;
  optionalRwDirs = validatedOptionalRwDirs;
  optionalRwFiles = validatedOptionalRwFiles;
  optionalRoDirs = validatedOptionalRoDirs;
  optionalRoFiles = validatedOptionalRoFiles;
  javaProxyIntegration = validatedJavaProxyIntegration;
  workspaceDir = validatedWorkspaceDir;
  symlinkScanExcludes = validatedSymlinkScanExcludes;
  proxyRedirects = validatedProxyRedirects;
  injectedCredentials = validatedInjectedCredentials;
}
