# ─────────────────────────────────────────────────────────────────────────────
# The package.
#
# Written callPackage-style so it can be built two ways:
#
#   * from this flake's overlay, which passes a filtered `src` and builds
#     against the host's nixpkgs;
#
#   * directly with callPackage by a configuration that pins this repository,
#     in which case the caller passes `src` (and maybe `version`) explicitly.
#
# A trap: `pkgs.src` exists in nixpkgs as a deprecation stub
# that throws, and callPackage fills every argument it can find in pkgs, with
# autoArgs beating defaults. Always pass `src` explicitly.
# ─────────────────────────────────────────────────────────────────────────────
{
  lib,
  rustPlatform,
  pkg-config,
  zstd,
  installShellFiles,
  stdenv,
  src,
  version ? (lib.importTOML ./Cargo.toml).package.version,
}:

rustPlatform.buildRustPackage {
  pname = "cellar";
  inherit src version;

  cargoLock.lockFile = ./Cargo.lock;

  # zstd-sys links nixpkgs' libzstd (nixpkgs asks it to, through pkg-config)
  # instead of compiling its own copy.
  nativeBuildInputs = [
    pkg-config
    installShellFiles
  ];
  buildInputs = [ zstd ];

  postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    for shell in bash zsh fish; do
      installShellCompletion --cmd cellar --$shell <($out/bin/cellar completions $shell)
    done
    mkdir -p $out/share/nushell/vendor/autoload
    $out/bin/cellar completions nushell > $out/share/nushell/vendor/autoload/cellar.nu
    install -Dm644 docs/FORMAT.md docs/GUARANTEES.md -t $out/share/doc/cellar
  '';

  # The test suite builds its own sandboxes under $TMPDIR and never touches
  # anything outside them, so it runs inside the Nix build sandbox.
  doCheck = true;

  meta = {
    description = "Keep chosen files and directories in a verified store next to your NixOS config, and put them back";
    longDescription = ''
      cellar saves named groups of files and directories into a directory that
      lives next to your NixOS configuration (and is tracked by git with it),
      and restores them to their original locations — manually, or on boot or
      rebuild if you ask for it. Writes are atomic and verified, memory use is
      bounded regardless of file size, history and per-entry encryption are
      optional.
    '';
    license = lib.licenses.unlicense;
    mainProgram = "cellar";
    platforms = lib.platforms.linux;
  };
}
