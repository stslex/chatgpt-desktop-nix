{
  lib,
  stdenv,
  stdenvNoCC,
  fetchurl,
  installShellFiles,
  makeWrapper,
  bubblewrap,
  jq,
  patchelf,
  binutils,
}:
let
  sources = lib.importJSON ./sources.json;
  inherit (sources) version;
  inherit (stdenv.hostPlatform) system;
  target = "${stdenv.hostPlatform.parsed.cpu.name}-unknown-linux-musl";
  archive = "codex-package-${target}.tar.gz";
in
stdenvNoCC.mkDerivation {
  pname = "codex";
  inherit version;

  src = fetchurl {
    urls = [
      "https://releases.openai.com/codex/releases/${version}/${archive}"
      "https://github.com/openai/codex/releases/download/rust-v${version}/${archive}"
    ];
    sha256 = sources.sha256.${system};
  };

  nativeBuildInputs = [
    installShellFiles
    makeWrapper
    jq
    patchelf
    binutils
  ];
  dontUnpack = true;
  dontFixup = true;

  installPhase = ''
    runHook preInstall
    root="$out/libexec/codex"
    mkdir -p "$root" "$out/bin"
    tar -xzf "$src" -C "$root"

    # The CLI resolves its manifest, exec server and sandbox relative to itself.
    # app-server expects a system bwrap on PATH. Respect an existing bwrap.
    makeWrapper "$root/bin/codex" "$out/bin/codex" --suffix PATH : "${bubblewrap}/bin"
    ln -s ../libexec/codex/bin/codex-code-mode-host "$out/bin/codex-code-mode-host"

    # The voice host uses glibc and looks up its bundled libraries via $ORIGIN.
    voice="$root/codex-resources/voice"
    patchelf --set-interpreter "${stdenv.cc.bintools.dynamicLinker}" \
      "$voice/bin/codex-voice-host"
    digest=$(sha256sum "$voice/bin/codex-voice-host" | cut -d' ' -f1)
    jq --arg digest "$digest" '.sha256["codex-resources/voice/bin/codex-voice-host"] = $digest' \
      "$voice/manifest.json" > "$voice/manifest.json.new"
    mv "$voice/manifest.json.new" "$voice/manifest.json"
    ${lib.optionalString stdenv.hostPlatform.isAarch64 ''
      # Older arm64 archives bundle a glibc rg; newer ones bundle a static rg.
      rg="$root/codex-path/rg"
      rgHeaders=$(LC_ALL=C readelf -lW "$rg") || exit 1
      if grep -Eq '^[[:space:]]*INTERP[[:space:]]' <<< "$rgHeaders"; then
        patchelf --set-interpreter "${stdenv.cc.bintools.dynamicLinker}" \
          --set-rpath "${lib.makeLibraryPath [ stdenv.cc.cc.lib ]}" "$rg"
      fi
    ''}

    export CODEX_HOME="$PWD/.codex"
    export TMPDIR="$PWD/tmp"
    mkdir -p "$CODEX_HOME" "$TMPDIR"
    for shell in bash fish zsh; do
      "$out/bin/codex" completion "$shell" > "codex.$shell"
      installShellCompletion --cmd codex "--$shell" "codex.$shell"
    done
    runHook postInstall
  '';

  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    root="$out/libexec/codex"
    test "$("$out/bin/codex" --version)" = "codex-cli $version"
    "$root/bin/codex-exec-server" --help >/dev/null
    "$root/codex-path/rg" --version
    "$root/codex-resources/bwrap" --version
    voice="$root/codex-resources/voice"
    commit=$(jq -er .buildCommit "$voice/manifest.json")
    test "$("$voice/bin/codex-voice-host" --build-commit)" = "$commit"
    runHook postInstallCheck
  '';

  meta = {
    description = "OpenAI Codex command-line coding agent";
    homepage = "https://github.com/openai/codex";
    license = lib.licenses.asl20;
    mainProgram = "codex";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
