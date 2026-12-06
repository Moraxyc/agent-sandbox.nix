{ pkgs }:
pkgs.buildGoModule {
  pname = "sandbox-proxy";
  version = pkgs.lib.fileContents ../../version.txt;
  src = ../proxy;
  vendorHash = null;
  subPackages = [
    "."
    "./cmd/sandbox-ssh-connect"
  ];

  __darwinAllowLocalNetworking = true;
}
