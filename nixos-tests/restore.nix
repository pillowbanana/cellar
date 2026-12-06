# NixOS VM test: automatic restores, ownership, and the symlink rule (G8).
{ self, pkgs }:

let
  common = {
    imports = [ self.nixosModules.default ];
    users.users.alice.isNormalUser = true;
    services.cellar.path = "/var/lib/cellar";
    services.cellar.enable = true;
  };
in
pkgs.testers.runNixOSTest {
  name = "cellar-restore";

  nodes = {
    auto = {
      imports = [ common ];
      # Test VMs leave out switch-to-configuration unless asked.
      system.switch.enable = true;
      services.cellar.restoreOn = [
        "boot"
        "switch"
      ];
    };
    manual = common;
  };

  testScript = ''
    def prepare(m):
        m.wait_for_unit("multi-user.target")
        m.succeed("install -d -o alice -g users /var/lib/cellar")
        m.succeed(
            "su - alice -c 'cellar init"
            " && mkdir -p ~/cfg/sub && echo stored > ~/cfg/a.txt && echo deep > ~/cfg/sub/b.txt"
            " && chmod 600 ~/cfg/sub/b.txt && cellar add cfg ~/cfg'"
        )
        # A system file saved by root into a cellar owned by alice.
        m.succeed("echo system > /etc/cellar-test.conf && chmod 640 /etc/cellar-test.conf")
        m.succeed("cellar add sys /etc/cellar-test.conf")
        m.succeed("test \"$(stat -c %U /var/lib/cellar/entries/sys.toml)\" = alice")
        m.succeed("cellar verify")
        # Drift.
        m.succeed("su - alice -c 'echo local > ~/cfg/a.txt'")
        m.succeed("rm /etc/cellar-test.conf")

    start_all()
    # Before the cellar exists, the boot restore is a quiet no-op, not a failure.
    auto.wait_for_unit("multi-user.target")
    auto.succeed("systemctl show -p Result cellar-restore.service | grep -q success")
    prepare(manual)
    prepare(auto)

    with subtest("by default nothing is restored automatically"):
        manual.shutdown()
        manual.start()
        manual.wait_for_unit("multi-user.target")
        manual.succeed("test \"$(cat /home/alice/cfg/a.txt)\" = local")
        manual.fail("test -e /etc/cellar-test.conf")
        manual.fail("systemctl cat cellar-restore.service")

    with subtest("restore at boot, with the right owners and modes"):
        auto.shutdown()
        auto.start()
        auto.wait_for_unit("multi-user.target")
        auto.succeed("systemctl show -p Result cellar-restore.service | grep -q success")
        auto.succeed("test \"$(cat /home/alice/cfg/a.txt)\" = stored")
        auto.succeed("test \"$(stat -c %U /home/alice/cfg/a.txt)\" = alice")
        auto.succeed("test \"$(stat -c %U:%a /home/alice/cfg/sub/b.txt)\" = alice:600")
        auto.succeed("test \"$(stat -c %U:%a /etc/cellar-test.conf)\" = root:640")
        auto.succeed("cellar undo --list | grep -q cfg")

    with subtest("restore on switch"):
        auto.succeed("su - alice -c 'echo again > ~/cfg/a.txt'")
        out = auto.succeed("/run/current-system/bin/switch-to-configuration test 2>&1")
        assert "cellar: restoring" in out, out
        auto.succeed("test \"$(cat /home/alice/cfg/a.txt)\" = stored")

    with subtest("a symlink planted by the user cannot redirect root's writes (G8)"):
        auto.succeed("mkdir -p /root/target && echo root-only > /root/target/a.txt && chmod 700 /root/target")
        auto.succeed("su - alice -c 'rm -rf ~/cfg && ln -s /root/target ~/cfg'")
        auto.succeed("cellar restore cfg -y")
        auto.succeed("test \"$(cat /root/target/a.txt)\" = root-only")
        auto.succeed("test \"$(stat -c %U /root/target/a.txt)\" = root")
        auto.succeed("test ! -L /home/alice/cfg")
        auto.succeed("test \"$(stat -c %U /home/alice/cfg/a.txt)\" = alice")
        auto.succeed("cellar verify")
  '';
}
