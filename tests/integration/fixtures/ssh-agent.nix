# Test fixture: SSH client + host ssh-agent forwarding in open network mode.
{ pkgs ? import ../../pinned-nixpkgs.nix { } }:
let
  sandbox = import ../../../default.nix { pkgs = pkgs; };
in sandbox.mkSandbox {
  pkg = pkgs.bashInteractive;
  binName = "bash";
  outName = "sandboxed-bash-ssh-agent";
  allowedPackages = [ pkgs.coreutils pkgs.python3Minimal ];
  allowSsh = true;
  allowSshAgent = true;
  allowUnixSockets = true;
}
