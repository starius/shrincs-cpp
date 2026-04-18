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
        lib = pkgs.lib;
        opensslDev = lib.getDev pkgs.openssl;
        opensslLib = lib.getLib pkgs.openssl;
        opensslOutLibDir =
          if pkgs.stdenv.hostPlatform.isDarwin
          then "${opensslLib}/lib/libssl.dylib"
          else "${opensslLib}/lib/libssl.so";
        opensslOutCryptoDir =
          if pkgs.stdenv.hostPlatform.isDarwin
          then "${opensslLib}/lib/libcrypto.dylib"
          else "${opensslLib}/lib/libcrypto.so";
        shellStdenv =
          if pkgs ? gcc14Stdenv then pkgs.gcc14Stdenv else pkgs.stdenv;
        shellCcBin = "${shellStdenv.cc}/bin";
      in {
        devShells.default = (pkgs.mkShell.override { stdenv = shellStdenv; }) {
          packages =
            (with pkgs; [
              autoconf
              automake
              bash
              cmake
              coreutils
              findutils
              gawk
              git
              go
              gnumake
              gnused
              gtest
              shellStdenv.cc
              libtool
              m4
              ninja
              openssl
              perl
              pkg-config
              python3
              ripgrep
            ])
            ++ pkgs.lib.optionals (pkgs ? boost) [ pkgs.boost ]
            ++ pkgs.lib.optionals (pkgs ? libsodium) [ pkgs.libsodium ]
            ++ pkgs.lib.optionals (pkgs ? liboqs) [ pkgs.liboqs ];
          shellHook = ''
            export CC='${shellCcBin}/cc'
            export CXX='${shellCcBin}/c++'
            export AR='${shellCcBin}/ar'
            export NM='${shellCcBin}/nm'
            export RANLIB='${shellCcBin}/ranlib'
            export OPENSSL_ROOT_DIR='${opensslDev}'
            export OPENSSL_INCLUDE_DIR='${opensslDev}/include'
            export OPENSSL_CRYPTO_LIBRARY='${opensslOutCryptoDir}'
            export OPENSSL_SSL_LIBRARY='${opensslOutLibDir}'
          '';
        };
      });
}
