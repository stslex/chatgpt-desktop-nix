{
  description = "Codex CLI from OpenAI's stable Linux releases";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forLinux = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      packages = forLinux (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          codex = pkgs.callPackage ./package.nix { };
        in
        {
          inherit codex;
          default = codex;
        }
      );

      checks = forLinux (system: {
        inherit (self.packages.${system}) codex;
      });

      apps = forLinux (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          update = pkgs.writeShellApplication {
            name = "update-codex";
            runtimeInputs = with pkgs; [
              coreutils
              curl
              jq
              cosign
            ];
            text = builtins.readFile ./update.sh;
          };
        in
        {
          update = {
            type = "app";
            program = nixpkgs.lib.getExe update;
            meta.description = "Verify the latest stable Codex release and update sources.json";
          };
        }
      );
    };
}
