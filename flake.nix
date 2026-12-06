{
  description = "Keep chosen files and directories in a verified store next to your NixOS config, and put them back";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;

      # Relies on Linux-only system calls (renameat2, openat2, inotify, the
      # kernel keyring) and on systemd for the services.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Only what the build reads, so editing the docs or the Nix files does not
      # rebuild the binary.
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./src
          ./docs
          (lib.fileset.maybeMissing ./tests)
        ];
      };

      # `src` is passed explicitly: see the comment at the top of package.nix.
      mkCellar = pkgs: pkgs.callPackage ./package.nix { inherit src; };
    in
    {
      # The entry point for a host that pins this repo by revision: applying the
      # overlay builds cellar against the *host's* nixpkgs, which keeps a second
      # nixpkgs out of the closure.
      overlays.default = final: _prev: {
        cellar = final.callPackage ./package.nix { inherit src; };
      };

      nixosModules.default = import ./module.nix { inherit self; };
      nixosModules.cellar = self.nixosModules.default;

      packages = forAllSystems (pkgs: rec {
        cellar = mkCellar pkgs;
        default = cellar;
      });

      apps = forAllSystems (pkgs: rec {
        cellar = {
          type = "app";
          program = lib.getExe (mkCellar pkgs);
          meta.description = "Save and restore files next to a NixOS config";
        };
        default = cellar;
      });

      # nix flake check: the package (which runs the test suite), a NixOS VM
      # test of the module, clippy with warnings as errors, and formatting.
      checks = forAllSystems (pkgs: {
        package = mkCellar pkgs;

        # Boots VMs (needs KVM): automatic restores, ownership, symlink safety.
        vm-restore = import ./nixos-tests/restore.nix { inherit self pkgs; };

        clippy = (mkCellar pkgs).overrideAttrs (old: {
          pname = "cellar-clippy";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
          buildPhase = ''
            runHook preBuild
            cargo clippy --offline --all-targets -- -D warnings
            runHook postBuild
          '';
          doCheck = false;
          installPhase = ''
            touch "$out"
          '';
        });

        fmt =
          pkgs.runCommand "cellar-fmt"
            {
              nativeBuildInputs = [
                pkgs.cargo
                pkgs.rustfmt
              ];
            }
            ''
              cd ${src}
              cargo fmt --check
              touch "$out"
            '';
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.zstd ];
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
          ];

          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";

          # Keep build output out of the checkout, so that it stays small and
          # builds stay fast even when the checkout is on a slow filesystem.
          shellHook = ''
            export CARGO_TARGET_DIR="''${XDG_CACHE_HOME:-$HOME/.cache}/cargo-target/cellar"
          '';
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
