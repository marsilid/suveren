"""What gets installed is pinned: locks with hashes, the base image by digest, narrow
rights in the release workflow."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def _pins(path: Path) -> dict[str, set[str]]:
    """package -> versions in a lock (a package can have one per Python version)."""
    pins: dict[str, set[str]] = {}
    for line in path.read_text("utf-8").splitlines():
        m = re.match(r"([a-z0-9][a-z0-9._-]*)==([^ ;\\]+)", line)
        if m:
            pins.setdefault(m.group(1).lower(), set()).add(m.group(2))
    return pins


def _hashed(path: Path) -> bool:
    text = path.read_text("utf-8")
    entries = [ln for ln in text.splitlines() if re.match(r"[a-z0-9]", ln)]
    return bool(entries) and text.count("--hash=sha256:") >= len(entries)


def test_browser_lock_is_the_base_lock_plus_playwright():
    base = _pins(ROOT / "packaging/requirements.txt")
    release = _pins(ROOT / "packaging/requirements-release.txt")
    browser = _pins(ROOT / "packaging/requirements-browser.txt")
    assert _hashed(ROOT / "packaging/requirements-browser.txt")
    for name, versions in base.items():
        assert browser.get(name) == versions, name
    for name in ("playwright", "greenlet"):
        assert browser[name] == release[name], name


def test_suveren_bat_installs_with_hashes():
    bat = (ROOT / "Suveren.bat").read_text("utf-8")
    assert "--require-hashes -r packaging\\requirements-browser.txt" in bat
    assert '-e ".[browser]"' not in bat
    assert "--no-deps -e ." in bat


def test_docker_base_image_is_pinned_by_digest():
    text = (ROOT / "Dockerfile").read_text("utf-8")
    stages = set()
    for line in (ln for ln in text.splitlines() if ln.startswith("FROM ")):
        parts = line.split()
        assert parts[1] in stages or re.search(r"@sha256:[0-9a-f]{64}$", parts[1]), line
        if len(parts) == 4:
            assert parts[2].upper() == "AS"
            stages.add(parts[3])
    assert {"base", "builder"} <= stages
    assert "--require-hashes -r packaging/requirements-build.txt" in text
    assert "pip wheel --no-index --no-build-isolation --no-deps" in text
    assert "pip install --no-cache-dir --no-index --no-deps /wheels/*.whl" in text


def test_backend_lock_is_an_exact_subset_of_the_release_lock():
    build = ROOT / "packaging/requirements-build.txt"
    release = (ROOT / "packaging/requirements-release.txt").read_text("utf-8")
    build_text = build.read_text("utf-8")
    blocks = re.findall(r"^([a-z0-9_-]+==[^\n]*\n(?:    --hash=[^\n]*\n)+)", build_text, re.M)
    assert set(_pins(build)) == {
        "editables",
        "hatchling",
        "packaging",
        "pathspec",
        "pluggy",
        "tomlkit",
        "trove-classifiers",
    }
    assert len(blocks) == len(_pins(build)) and all(b in release for b in blocks)


def test_release_writes_to_the_repository_only_in_the_publishing_job():
    text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    jobs = re.split(r"\n  (?=[a-z-]+:\n)", text.split("\njobs:\n", 1)[1])
    writers = [j.split(":", 1)[0] for j in jobs if "contents: write" in j]
    assert writers == ["github-release"]
    assert "permissions: {}" in text.split("\njobs:\n", 1)[0]
    publishing = next(j for j in jobs if j.startswith("github-release"))
    assert "pip install" not in publishing and "checkout" not in publishing


def test_release_gates_build_and_publication_on_the_tagged_revision():
    text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    assert "  windows-exe:\n    needs: validate-release" in text
    assert "  verify-windows-runtime:\n    needs: windows-exe" in text
    assert "  verify-python-artifacts:\n    needs: verify-windows-runtime" in text
    assert "  github-release:\n    needs: verify-python-artifacts" in text
    pypi_job = text.split("  pypi:\n", 1)[1]
    assert "    needs: github-release\n" in pypi_job
    validation = text.split("  validate-release:\n", 1)[1].split("\n  windows-exe:\n", 1)[0]
    assert "ref: ${{ github.sha }}" in validation and "python tools/release_checks.py" in validation


def test_release_ref_is_data_not_shell_source():
    text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    assert "github.ref_name" not in text
    assert "os.environ['GITHUB_REF_NAME']" in text and '"--ref=$env:GITHUB_REF_NAME"' in text


def test_dependabot_watches_pip_and_docker():
    text = (ROOT / ".github/dependabot.yml").read_text("utf-8")
    for ecosystem in ("github-actions", "pip", "docker"):
        assert f"package-ecosystem: {ecosystem}" in text


def test_ci_audits_the_locks():
    ci = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
    for lock in (
        "requirements.txt",
        "requirements-browser.txt",
        "requirements-release.txt",
        "requirements-build.txt",
    ):
        assert f"--require-hashes -r packaging/{lock}" in ci


def test_suveren_bat_explains_a_failed_install():
    bat = (ROOT / "Suveren.bat").read_text("utf-8")
    assert bat.count("--log .venv\\install.log") == 2
    assert "Последние строки журнала установки" in bat and "DO NOT MATCH THE HASHES" in bat


def test_manual_dispatch_never_publishes_or_signs_and_build_cannot_publish():
    workflow = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    gate = (
        "github.event_name == 'push' && !github.event.deleted "
        "&& startsWith(github.ref, 'refs/tags/')"
    )
    windows = workflow.split("  windows-exe:\n", 1)[1].split("\n  verify-python-artifacts:", 1)[0]
    assert "id-token: write" not in windows and "attestations: write" not in windows
    assert "python packaging/build_exe.py --prepared" in windows
    for name in ("github-release", "pypi"):
        snippet = workflow.split(f"  {name}:\n", 1)[1].split("    runs-on:", 1)[0]
        assert f"    if: {gate}\n" in snippet
    github_job = workflow.split("  github-release:\n", 1)[1].split("\n  pypi:", 1)[0]
    assert "actions/attest-build-provenance@" in github_job


def test_release_validates_exact_files_before_upload_and_clean_install():
    workflow = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    assert workflow.index("release_artifacts.py write dist") < workflow.index(
        "actions/upload-artifact@"
    )
    assert workflow.index("release_artifacts.py verify artifact") < workflow.index(
        "Clean installs and CLI entry points"
    )
    assert "path: dist/*" not in workflow and "files: dist/*" not in workflow


def test_windows_source_launcher_checks_real_interpreters_and_preserves_old_envs():
    bat = (ROOT / "Suveren.bat").read_text("utf-8").lower()
    assert "where python" not in bat
    assert bat.index("goto :existing_venv") < bat.index("py -3.13 -c") < bat.index("py -3 -c")
    assert bat.index("py -3 -c") < bat.index("\npython -c")
    assert 'if exist ".venv" goto :old_venv' in bat
    assert "rmdir " not in bat and "del /" not in bat
    assert "--no-index --no-build-isolation --no-deps -e ." in bat


def test_release_cannot_skip_native_and_wheel_pdf_verification():
    workflow = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    windows = workflow.split("  verify-windows-runtime:\n", 1)[1].split(
        "  verify-python-artifacts:", 1
    )[0]
    assert "release_artifacts.py verify artifact" in windows
    assert "tools/windows_smoke.py artifact/Suveren.exe" in windows
    assert "--manifest artifact/SHA256SUMS.txt" in windows
    assert "Suveren.bat --version" in windows and "Windows-print-fixtures" in windows
    python = workflow.split("  verify-python-artifacts:\n", 1)[1].split("  github-release:", 1)[0]
    assert "Windows-print-fixtures" in python
    assert "verify-whl/bin/python -I -m suveren.report_selftest" in python
    assert "verify_report_sample.py native-print wheel-print" in python
    assert "continue-on-error" not in windows + python
