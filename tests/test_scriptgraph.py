from suveren.checks import Status
from suveren.render import initiator_url
from suveren.scriptgraph import SITE, build, graph_check, svg

GTM = "https://www.googletagmanager.com/gtm.js?id=GTM-X"
INITIATORS = {
    "https://site.ru/app.js": "",
    "https://cdn.site.ru/vendor.js": "",
    GTM: "https://site.ru/app.js",  # the site's own script loads the tag manager
    "https://mc.yandex.ru/metrika/tag.js": "",
    "https://connect.facebook.net/en_US/fbevents.js": GTM,  # chosen by the tag manager
    "https://ads.example-net.com/x.js": "https://connect.facebook.net/en_US/fbevents.js",
}


def test_graph_nodes_edges_and_depth():
    g = build(INITIATORS, "site.ru")
    assert set(g.third_party) == {
        "googletagmanager.com",
        "yandex.ru",
        "facebook.net",
        "example-net.com",
    }
    assert ("googletagmanager.com", "facebook.net") in g.edges
    assert (SITE, "googletagmanager.com") in g.edges  # own script = the site
    assert g.depth["example-net.com"] == 3
    assert g.indirect == ["example-net.com", "facebook.net"]


def test_check_names_what_the_site_did_not_choose():
    check = graph_check(build(INITIATORS, "site.ru"))
    assert check.status is Status.WARN and check.id == "SUV-WEB-011"
    assert "доменов в журнале: 4" in check.details and "сторонний источник (2)" in check.details
    assert "3 звена" in check.details
    direct = {"https://mc.yandex.ru/metrika/tag.js": ""}
    assert graph_check(build(direct, "site.ru")).status is Status.OK
    assert graph_check(build({}, "site.ru")).status is Status.OK


def test_missing_origin_is_not_a_zero_length_path():
    # A → B is observed, but there is no edge from the site to A.
    ll = {"https://b.example/b.js": "https://a.example/a.js"}
    graph = build(ll, "site.ru")
    assert graph.depth == {SITE: 0}
    assert graph.indirect == ["b.example"]
    check = graph_check(graph)
    assert check.status is Status.WARN
    assert "b.example — через a.example" in check.details
    assert "длина неизвестна" in check.details and "0 звеньев" not in check.details
    image = svg(graph)
    assert "a.example → b.example" in image and "Путь от сайта не установлен" in image
    assert "site.ru →" not in image


def test_unattributed_script_requests_stay_unknown_instead_of_becoming_direct():
    for source in ({}, {"type": "parser"}, {"type": "script", "stack": {}}, {"type": "other"}):
        marker = initiator_url(source)
        graph = build({"https://a.example/a.js": marker}, "site.ru")
        assert not graph.edges and graph.indirect == []
        assert graph_check(graph).status is Status.UNKNOWN
        assert "загрузчик неизвестен" in svg(graph)


def test_closed_cycle_and_reachable_component_remain_separate():
    graph = build(
        {
            "https://a.example/a.js": "https://b.example/b.js",
            "https://b.example/b.js": "https://a.example/a.js",
            "https://known.example/k.js": "",
        },
        "site.ru",
    )
    assert graph.depth == {SITE: 0, "known.example": 1}
    check = graph_check(graph)
    assert "1 звено." in check.details and "длина неизвестна" in check.details
    image = svg(graph)
    assert "a.example → b.example" in image and "b.example → a.example" in image
    assert "site.ru → known.example" in image


def test_svg_is_self_contained_and_escaped():
    g = build({**INITIATORS, "https://x.io/<b>.js": GTM}, "site.ru")
    out = svg(g)
    assert out.startswith("<svg") and "<script" not in out
    assert "<b>" not in out
    assert svg(build({}, "site.ru")) == ""


def test_initiator_from_devtools_stack():
    parser = {"type": "parser", "url": "https://site.ru/"}
    assert initiator_url(parser) == "https://site.ru/"
    assert build({"https://a.example/a.js": initiator_url(parser)}, "site.ru").edges == {
        (SITE, "a.example")
    }
    parser["url"] = "https://frame.invalid/"
    framed = build({"https://a.example/a.js": initiator_url(parser)}, "site.ru")
    assert ("frame.invalid", "a.example") in framed.edges and SITE not in framed.loaders(
        "a.example"
    )
    nested = {
        "type": "script",
        "stack": {
            "callFrames": [{"url": ""}],
            "parent": {"callFrames": [{"url": "https://www.googletagmanager.com/gtm.js"}]},
        },
    }
    assert initiator_url(nested) == "https://www.googletagmanager.com/gtm.js"
