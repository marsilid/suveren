"""PyInstaller entry point for Suveren.exe."""

import sys

from suveren._plugin_worker import main as plugin_worker
from suveren.cli import main_exe
from suveren.plugins import WORKER_FLAG

if sys.argv[1:] == [WORKER_FLAG]:
    plugin_worker()
elif sys.argv[1:2] == ["--self-test-plugin"]:
    from suveren.plugin_selftest import main

    main()
elif sys.argv[1:2] == ["--self-test-report"]:
    # Exercise THIS archive's templates, fonts, Playwright driver and PDF pipeline.
    from suveren.report_selftest import main

    main(sys.argv[2:])
else:
    main_exe()
