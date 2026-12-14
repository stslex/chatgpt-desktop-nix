# Codex CLI for NixOS

This branch packages OpenAI's stable Linux CLI for x86_64 and aarch64. The
only flake input is nixpkgs. ChatGPT Desktop has its own release cycle on main.

```sh
nix run github:stslex/chatgpt-desktop-nix/codex-cli -- --version
```

In a consuming flake, add the input and select its package.

```nix
inputs.codex-cli = {
  url = "github:stslex/chatgpt-desktop-nix/codex-cli";
  inputs.nixpkgs.follows = "nixpkgs";
};

# In a Home Manager module receiving inputs and pkgs
home.packages = [ inputs.codex-cli.packages.${pkgs.stdenv.hostPlatform.system}.codex ];
```

Use `nix flake update codex-cli` in the consuming flake and rebuild to adopt
a new pin. Existing locks continue to use their selected release.

## Packaging and updates

The package installs the complete upstream archive under `libexec/codex`.
The launcher appends bubblewrap from nixpkgs to the CLI's PATH so app-server
can find it even when the user profile has no system bubblewrap.
The voice helper gets a Nix glibc loader and a matching digest in its manifest.
The arm64 ripgrep binary also needs a Nix loader and libgcc search path.

From a checkout of this branch, run `nix run .#update` and `nix flake check`.
The updater reads [OpenAI's stable channel](https://releases.openai.com/codex/channels/latest)
and checks each new archive's SHA-256 and Sigstore signature against the
OpenAI release workflow at the exact release tag. The updater refuses
downgrades and changed hashes for an existing version.

The scheduled GitHub Actions workflow lives on `main`. It publishes only
`sources.json` after both native Linux builds and their install checks pass.
