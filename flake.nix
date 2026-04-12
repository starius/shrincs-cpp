{
  description = "SHRINCS development shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in {
        devShells.default = pkgs.mkShell {
          packages =
            (with pkgs; [
              bash
              cmake
              gcc
              gnumake
              gtest
              ninja
              openssl
              pkg-config
              python3
              ripgrep
            ])
            ++ pkgs.lib.optionals (pkgs ? boost) [ pkgs.boost ]
            ++ pkgs.lib.optionals (pkgs ? libsodium) [ pkgs.libsodium ]
            ++ pkgs.lib.optionals (pkgs ? liboqs) [ pkgs.liboqs ];
        };
      });
}
