# Test fixture: restricted network with all HTTP/HTTPS blocked and SSH allowed
# only to explicit host:port entries via the proxy tunnel.
{ sshPort ? "18953", pkgs ? import ../../pinned-nixpkgs.nix { } }:
let
  sandbox = import ../../../default.nix { pkgs = pkgs; };
in sandbox.mkSandbox {
  pkg = pkgs.bashInteractive;
  binName = "bash";
  outName = "sandboxed-bash-ssh-tunnel";
  allowedPackages = [ pkgs.coreutils pkgs.python3Minimal ];
  allowedDomains = [ ];
  allowedSshHosts = [
    "allowed.ssh.test"
    "alt.ssh.test:2222"
  ];
  _proxyRedirects = {
    "allowed.ssh.test:22" = "127.0.0.1:${sshPort}";
    "alt.ssh.test:2222" = "127.0.0.1:${sshPort}";
  };
}
