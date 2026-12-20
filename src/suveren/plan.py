"""What one scan runs: the profile, ``--checks`` and the ``--no-*`` switches turned
into modules, browser mode and pages. ``scan``, ``batch`` and the menu share it, so
they behave the same."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TypedDict

from suveren.catalog import ATTACK, BY_ID, SelectionError, modules_for, required_modules, select
from suveren.crawl import DEFAULT_PAGES

SCAN_MODULES = (
    "compliance", "blocklist", "mail", "security", "subdomains", "cutoff", "formleaks", "ownsite",
)  # fmt: skip
# The cutoff experiment opens the site three more times in a browser: on request only.
# The form experiment types into the site's forms: only with its own flag, never by a
# profile, so nobody runs it on a site without meaning to.
DEFAULT_MODULES = frozenset(SCAN_MODULES) - {"cutoff", "formleaks", "ownsite"}
OWN_SITE_ONLY = (
    "вводит тестовые данные в формы и прощупывает сайт, поэтому работает только для своего "
    "сайта: добавьте --own-site и подтвердите владение (suveren verify сайт)"
)
DEEP_PAGES = 12
SKIP_FLAGS = {
    "compliance": "--no-152fz",
    "blocklist": "--no-blocklist",
    "mail": "--no-mail",
    "security": "--no-security",
    "subdomains": "--no-subdomains",
}


class Profile(str, Enum):
    quick = "quick"  # foreign services only: seconds, no extra requests
    standard = "standard"  # everything passive over HTTP (the default)
    deep = "deep"  # plus a real browser, more inner pages and the cutoff experiment


PROFILE_HELP = (
    "quick — только иностранные сервисы; standard — все проверки (по умолчанию); "
    f"deep — браузер, по умолчанию до {DEEP_PAGES} внутренних страниц и эксперимент "
    "с отключением иностранных сервисов (--cutoff)."
)


@dataclass(frozen=True, slots=True)
class ScanPlan:
    modules: frozenset[str]
    browser: bool
    pages: int
    only: frozenset[str] | None = None  # check IDs to report; None = all
    required: frozenset[str] | None = None  # chosen checks whose absence means lost coverage

    def kwargs(self) -> ScanKwargs:
        """Arguments for ``run_scan``; typed, so mypy checks them against its signature."""
        on = self.modules.__contains__
        return ScanKwargs(
            compliance=on("compliance"),
            blocklist=on("blocklist"),
            mail=on("mail"),
            security=on("security"),
            subdomains=on("subdomains"),
            cutoff=on("cutoff"),
            formleaks=on("formleaks"),
            ownsite=on("ownsite"),
            browser=self.browser,
            pages=self.pages,
            only=self.only,
            required=self.required,
        )


class ScanKwargs(TypedDict):
    """One key per name in SCAN_MODULES (a test keeps them in step), plus the rest."""

    compliance: bool
    blocklist: bool
    mail: bool
    security: bool
    subdomains: bool
    cutoff: bool
    formleaks: bool
    ownsite: bool
    browser: bool
    pages: int
    only: frozenset[str] | None
    required: frozenset[str] | None


def _unavailable(
    check_id: str, *, browser: bool, form_leaks: bool, own_site: bool, skip: set[str]
) -> str:
    spec = BY_ID[check_id]
    if spec.module == "company":
        return "выполняется командой suveren company, а не scan или batch"
    disabled = required_modules(check_id) & skip
    if disabled:
        switches = ", ".join(SKIP_FLAGS.get(m, m) for m in sorted(disabled))
        return f"отключено: {switches}"
    if spec.module == "formleaks" and not form_leaks:
        return "проверка форм требует --form-leaks и --own-site"
    if spec.module == "ownsite" and not own_site:
        return OWN_SITE_ONLY
    if "browser" in spec.tags and spec.module not in {"cutoff", "formleaks"} and not browser:
        return "нужен --browser или --profile deep"
    if spec.diagnostic:
        return "это сообщение о сбое модуля, а не самостоятельная проверка"
    return ""


def _selection(
    checks: str, *, browser: bool, form_leaks: bool, own_site: bool, skip: set[str]
) -> tuple[frozenset[str], frozenset[str]]:
    picked: set[str] = set()
    required: set[str] = set()
    for word in (w.strip() for w in checks.split(",") if w.strip()):
        ids = select(word)
        excluded = {
            i: why
            for i in sorted(ids)
            if (why := _unavailable(
                i, browser=browser, form_leaks=form_leaks, own_site=own_site, skip=skip
            ))
        }  # fmt: skip
        available = ids - excluded.keys()
        if not available:
            reasons = "; ".join(dict.fromkeys(excluded.values()))
            raise SelectionError(f"--checks: «{word}» не выполнится: {reasons}")
        picked.update(available)
        # A scenario only emits a row when there is evidence of that scenario. Do not
        # require it incidentally via e.g. "mail", but do when it is itself requested.
        ordinary = {i for i in available if BY_ID[i].group != ATTACK}
        required.update(ordinary or available)
    if not picked:
        raise SelectionError("--checks: пустой список проверок")
    return frozenset(picked), frozenset(required)


def make_plan(
    profile: Profile = Profile.standard,
    checks: str | None = None,
    *,
    browser: bool = False,
    pages: int | None = None,
    skip: frozenset[str] | set[str] = frozenset(),
    cutoff: bool = False,
    form_leaks: bool = False,
    own_site: bool = False,
) -> ScanPlan:
    """Choose runnable checks. An impossible selection is an error, not a clean scan."""
    skipped = set(skip)
    if profile is Profile.deep:
        browser = True
    if pages is None:
        pages = DEEP_PAGES if profile is Profile.deep else DEFAULT_PAGES
    modules = set() if profile is Profile.quick else set(DEFAULT_MODULES)
    if cutoff or profile is Profile.deep:
        modules.add("cutoff")
    if form_leaks and not own_site:
        raise SelectionError(f"--form-leaks {OWN_SITE_ONLY}")
    if form_leaks:
        modules.add("formleaks")
    if own_site:
        modules.add("ownsite")
    only: frozenset[str] | None = None
    required: frozenset[str] | None = None
    if checks is not None:
        only, required = _selection(
            checks, browser=browser, form_leaks=form_leaks, own_site=own_site, skip=skipped
        )
        modules = modules_for(set(only)) & set(SCAN_MODULES)
        if cutoff:
            modules.add("cutoff")
        if own_site:
            modules.add("ownsite")
        if form_leaks:
            modules.add("formleaks")
    modules -= skipped
    return ScanPlan(frozenset(modules), browser, pages, only, required)
