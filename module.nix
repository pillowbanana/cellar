# ─────────────────────────────────────────────────────────────────────────────
# The NixOS module.
#
#   * installs cellar and tells every invocation (including `sudo cellar`,
#     which drops the environment) where the cellar lives;
#   * optionally restores entries on boot and/or on every switch — off by
#     default: restoring is something you ask for;
#   * optionally runs the drift watcher as a user service.
#
# Restores run as root but write into home directories with the owner's
# credentials (docs/GUARANTEES.md, G8), so they are safe to automate.
# ─────────────────────────────────────────────────────────────────────────────
{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.cellar;
  system = pkgs.stdenv.hostPlatform.system;

  # The same command for boot and switch. `--auto` implies --yes, skips
  # encrypted entries it cannot unlock and entries it cannot restore, and
  # reports them.
  restoreCommand = lib.escapeShellArgs (
    [
      (lib.getExe cfg.package)
      "--cellar"
      cfg.path
    ]
    ++ lib.optionals (cfg.keyFile != null) [
      "--key-file"
      cfg.keyFile
    ]
    ++ [
      "restore"
      "--auto"
    ]
    ++ cfg.entries
  );

  notInStore = name: value: {
    assertion = value == null || !(lib.hasPrefix "/nix/store" value);
    message = "services.cellar.${name} must not point into the Nix store (got ${toString value}).";
  };
in
{
  options.services.cellar = {
    enable = lib.mkEnableOption "cellar";

    package = lib.mkOption {
      type = lib.types.package;
      # pkgs.cellar exists when this flake's overlay is applied; otherwise
      # fall back to the flake's own build.
      default = pkgs.cellar or self.packages.${system}.default;
      defaultText = lib.literalExpression "pkgs.cellar or cellar.packages.\${system}.default";
      description = "Package providing the cellar binary.";
    };

    path = lib.mkOption {
      # A string on purpose, never a Nix path: `./cellar` would copy the whole
      # cellar into the world-readable Nix store at evaluation time.
      type = lib.types.strMatching "/.*";
      default = "/etc/nixos/cellar";
      example = "/etc/nixos/cellar";
      description = ''
        Absolute path of the cellar directory, as a string (not a Nix path:
        that would copy the cellar into the Nix store).
      '';
    };

    restoreOn = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "boot"
          "switch"
        ]
      );
      default = [ ];
      example = [ "switch" ];
      description = ''
        When to restore entries automatically. Empty (the default) means
        never: you restore by hand with `cellar restore`.

        * `"boot"`: a oneshot service at every boot, once local filesystems
          are mounted.
        * `"switch"`: during the activation of `nixos-rebuild switch` / `test`
          (not `boot`), with its output in the rebuild log.

        Every automatic restore keeps an undo record (`cellar undo --list`).
      '';
    };

    entries = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "myapp"
        "ssh"
      ];
      description = "Entries to restore automatically. Empty means all of them.";
    };

    keyFile = lib.mkOption {
      type = lib.types.nullOr (lib.types.strMatching "/.*");
      default = null;
      example = "/var/lib/cellar/key.txt";
      description = ''
        An age identity file (see `cellar key add`) used to unlock encrypted
        entries during automatic restores. Without it, encrypted entries are
        skipped with a warning. A string, so the key never enters the Nix
        store; keep the file readable by root only.
      '';
    };

    watch = {
      enable = lib.mkEnableOption "the cellar drift watcher (a user service that notifies when live files drift from the cellar)";

      user = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "alice";
        description = "Run the watcher only for this user. `null` runs it for every user who logs in.";
      };

      interval = lib.mkOption {
        type = lib.types.ints.positive;
        default = 300;
        description = "Seconds between full rescans. Changes are noticed immediately through inotify; the rescan is a safety net.";
      };

      notify = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Send desktop notifications. When false, drift is only logged to the journal.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      (notInStore "path" cfg.path)
      (notInStore "keyFile" cfg.keyFile)
    ];

    environment.systemPackages = [ cfg.package ];

    environment.etc."cellar/config.toml".text = ''
      # Written by the NixOS module services.cellar. Do not edit.
      path = ${builtins.toJSON cfg.path}
    '';

    systemd.services.cellar-restore = lib.mkIf (lib.elem "boot" cfg.restoreOn) {
      description = "Restore cellar entries";
      documentation = [ "https://github.com/alice/cellar" ];
      wantedBy = [ "multi-user.target" ];
      after = [
        "local-fs.target"
        "nss-user-lookup.target"
      ];
      unitConfig.RequiresMountsFor = [
        cfg.path
        "/home"
      ];
      # Changing the configuration must not trigger a restore on switch; that
      # is what restoreOn = [ "switch" ] is for.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = restoreCommand;
        # No kernel keyring for system services: the key file is the way.
        Environment = [ "CELLAR_NO_KEYRING=1" ];
      };
    };

    system.activationScripts.cellar-restore = lib.mkIf (lib.elem "switch" cfg.restoreOn) {
      deps = [
        "users"
        "groups"
        "specialfs"
      ];
      # NIXOS_ACTION is set by switch-to-configuration (switch, test); it is
      # unset during the activation at boot, which "boot" covers instead.
      text = ''
        case "''${NIXOS_ACTION-}" in
          switch|test)
            echo "cellar: restoring entries..."
            CELLAR_NO_KEYRING=1 ${restoreCommand} \
              || echo "cellar: some entries were not restored (see above); activation continues" >&2
            ;;
        esac
      '';
    };

    systemd.user.services.cellar-watch = lib.mkIf cfg.watch.enable {
      description = "Notify when files drift from the cellar";
      documentation = [ "https://github.com/alice/cellar" ];
      wantedBy = [ "default.target" ];
      after = [ "dbus.socket" ];
      unitConfig = lib.optionalAttrs (cfg.watch.user != null) {
        ConditionUser = cfg.watch.user;
      };
      environment.DBUS_SESSION_BUS_ADDRESS = "unix:path=%t/bus";
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe cfg.package)
            "--cellar"
            cfg.path
            "watch"
            "--interval"
            (toString cfg.watch.interval)
          ]
          ++ lib.optional (!cfg.watch.notify) "--no-notify"
        );
        Restart = "on-failure";
        RestartSec = 10;
        # A watcher only reads; keep it on a short leash.
        Nice = 10;
        IOSchedulingClass = "idle";
        MemoryMax = "128M";
      };
    };
  };
}
