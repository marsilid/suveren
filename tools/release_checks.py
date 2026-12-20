"""Run the release's offline smoke/regression tests, not the integration suite."""

import os
import sys

# These modules have only local fixtures or mock transports. New integration suites
# should not start running on release tags just because they were collected by pytest.
TESTS = (
    "tests/test_catalog.py",
    "tests/test_cli.py",
    "tests/test_clirus.py",
    "tests/test_control_chars.py",
    "tests/test_lock.py",
    "tests/test_pypi_readme.py",
    "tests/test_prerelease.py",
    "tests/test_offline_release_print.py",
    "tests/test_release_artifacts.py",
    "tests/test_report_accessibility.py",
    "tests/test_report_evidence_display.py",
    # The opt-in real-browser navigation test runs separately; this gate never spawns a browser.
    "tests/test_report_navigation.py::test_native_section_menu_counts_only_rendered_destinations",
    "tests/test_report_navigation.py::test_filters_follow_actions_and_are_labelled_keyboard_controls",
    "tests/test_report_overview.py",
    "tests/test_report_owner_actions.py",
    "tests/test_report_print.py",
    "tests/test_supply_chain.py",
    "tests/test_windows_build.py",
    "tests/test_release_windows_smoke.py",
)

NO_IO = frozenset({
    "os.exec", "os.fork", "os.forkpty", "os.posix_spawn", "os.startfile", "os.startfile/2",
    "os.system", "socket.bind", "socket.connect", "socket.getaddrinfo", "socket.gethostbyaddr",
    "socket.gethostbyname", "socket.getnameinfo", "socket.sendmsg", "socket.sendto",
    "subprocess.Popen",
})  # fmt: skip


def main() -> int:
    attempted: set[str] = set()

    def offline(event: str, _args: tuple[object, ...]) -> None:
        if event in NO_IO:
            attempted.add(event)
            raise RuntimeError(f"offline release checks blocked {event}")

    sys.addaudithook(offline)
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    # Environment/config extras must not broaden the release's test selection.
    os.environ.pop("PYTEST_ADDOPTS", None)
    os.environ.pop("PYTEST_PLUGINS", None)
    import pytest

    result = int(pytest.main(["-q", "-o", "addopts=", *TESTS]))
    if attempted:
        # Fail even if the operation caught the exception and continued.
        events = ", ".join(sorted(attempted))
        print(f"Offline release checks tried to use: {events}", file=sys.stderr)
        return 1
    return result


if __name__ == "__main__":
    raise SystemExit(main())
