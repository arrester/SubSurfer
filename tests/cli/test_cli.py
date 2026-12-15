import json
import socket
import sys
import webbrowser
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest

from subsurfer import subsurfer
from subsurfer.core.cli.parser import create_parser
from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.controller import controller
from subsurfer.core.controller.controller import SubSurferController
from subsurfer.core.handler.web import web_scanner


TARGET = "example.test"
WEB_HOST = "www.example.test"
OTHER_HOST = "mail.example.test"
WEB_URL = f"https://{WEB_HOST}"
SUBDOMAINS = {WEB_HOST, OTHER_HOST}
WEB_RESULTS = {
    "web_services": {WEB_URL: {"nginx": {"versions": ["1.26"], "categories": []}}},
    "web_servers": {WEB_HOST},
    "enabled_services": {OTHER_HOST},
    "all_urls": {WEB_HOST: [(WEB_URL, 443)]},
    "cloud_endpoints": [{
        "provider": "AWS",
        "service": "Amazon S3",
        "endpoint": "images.s3.amazonaws.com",
        "sources": ["page-link"],
    }],
}


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setattr(subsurfer, "get_version_notification", lambda: None)
    monkeypatch.setattr(subsurfer, "print_banner", Mock())
    monkeypatch.setattr(SubSurferController, "collect_subdomains", AsyncMock(return_value=SUBDOMAINS))
    monkeypatch.setattr(SubSurferController, "scan_web_services", AsyncMock(return_value=WEB_RESULTS))
    monkeypatch.setattr(SubSurferController, "scan_takeover", AsyncMock(return_value=[]))


@pytest.fixture
def forbid_view(monkeypatch):
    bind = Mock(side_effect=PermissionError("Loopback binding unavailable in test"))
    browser = Mock(side_effect=AssertionError("The browser should not open"))
    monkeypatch.setattr(socket.socket, "bind", bind)
    monkeypatch.setattr(webbrowser, "open", browser)
    return bind, browser


async def run_cli(monkeypatch, output_path, *flags):
    monkeypatch.setattr(
        sys, "argv", ["subsurfer", "-t", TARGET, "-o", str(output_path), *flags]
    )
    await subsurfer.main()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("flag", "expected"),
    [
        ("-pipesub", f"{OTHER_HOST}\n{WEB_HOST}\n"),
        ("-pipeweb", f"{WEB_URL}:443\n"),
        ("-pipeact", f"{OTHER_HOST}\n"),
        ("-pipewsub", f"{WEB_HOST}\n"),
        ("-pipejson", {
            "subdomains": SUBDOMAINS,
            "web_servers": [WEB_HOST],
            "enabled_services": [OTHER_HOST],
            "all_urls": {WEB_HOST: [[WEB_URL, 443]]},
            "cloud_endpoints": WEB_RESULTS["cloud_endpoints"],
            "vulnerable_takeover": [],
        }),
    ],
)
async def test_pipeline_output_stays_machine_readable(
    monkeypatch, tmp_path, capsys, scan, forbid_view, flag, expected
):
    bind, browser = forbid_view
    output_path = tmp_path / "results.txt"
    await run_cli(monkeypatch, output_path, flag)

    bind.assert_not_called()
    browser.assert_not_called()
    actual = capsys.readouterr()
    assert actual.err == ""
    if flag == "-pipejson":
        results = json.loads(actual.out)
        results["subdomains"] = set(results["subdomains"])
        assert results == expected
    else:
        assert actual.out == expected
    assert WEB_HOST in output_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_no_view_keeps_terminal_results(monkeypatch, tmp_path, capsys, scan, forbid_view):
    bind, browser = forbid_view
    output_path = tmp_path / "results.txt"
    await run_cli(monkeypatch, output_path, "--no-view")

    bind.assert_not_called()
    browser.assert_not_called()
    assert WEB_HOST in capsys.readouterr().out
    assert WEB_HOST in output_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_view_bind_failure_keeps_terminal_results(monkeypatch, tmp_path, capsys, scan, forbid_view):
    bind, browser = forbid_view
    output_path = tmp_path / "results.txt"
    await run_cli(monkeypatch, output_path)

    bind.assert_called_once()
    browser.assert_not_called()
    actual = capsys.readouterr()
    assert WEB_HOST in actual.out
    assert "Loopback binding unavailable in test" in actual.err
    assert WEB_HOST in output_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_default_view_keeps_terminal_output(monkeypatch, tmp_path, capsys):
    local_url = "http://127.0.0.1:49152/results/"
    output_path = tmp_path / "results.txt"
    port_url = f"{WEB_URL}:80"
    analysis = WEB_RESULTS["web_services"][WEB_URL]
    takeover = {
        "domain": OTHER_HOST,
        "service": "Example service",
        "cname": "unclaimed.example.test",
        "vulnerable": True,
    }
    captured = {}

    async def discover():
        captured["discovery"] = capsys.readouterr().out
        return SUBDOMAINS

    passive_handler = controller.PassiveHandler

    def make_passive_handler(target, silent):
        handler = passive_handler(target, silent=silent)
        handler.scanners = [("crt.sh", Mock(scan=discover))]
        return handler

    async def enter_scanner(scanner):
        return scanner

    async def check_web_server(scanner, subdomain, port):
        captured[subdomain] = capsys.readouterr().out
        if subdomain == WEB_HOST:
            scanner.all_urls[subdomain] = [(port_url, port)]
            return True, port_url, analysis
        return False, "", {}

    def start_view(view):
        view.url = local_url
        return view

    async def wait_for_exit():
        captured["final"] = capsys.readouterr().out

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setattr(subsurfer, "get_version_notification", lambda: None)
    monkeypatch.setattr(subsurfer, "print_banner", Mock())
    monkeypatch.setattr(subsurfer, "Thread", Mock())
    monkeypatch.setattr(subsurfer.ResultsView, "__enter__", start_view)
    monkeypatch.setattr(subsurfer.ResultsView, "__exit__", Mock())
    monkeypatch.setattr(subsurfer, "wait_for_results_view", wait_for_exit)
    monkeypatch.setattr(controller, "PassiveHandler", make_passive_handler)
    monkeypatch.setattr(web_scanner, "HAS_WAPPALYZER", False)
    monkeypatch.setattr(web_scanner.WebScanner, "__aenter__", enter_scanner)
    monkeypatch.setattr(web_scanner.WebScanner, "check_web_server", check_web_server)
    monkeypatch.setattr(web_scanner.WebScanner, "_is_host_active", lambda scanner, host: True)
    monkeypatch.setattr(controller.TakeoverHandler, "check_domain", AsyncMock(
        side_effect=lambda subdomain: takeover if subdomain == OTHER_HOST else None,
    ))

    await run_cli(monkeypatch, output_path, "--port", "80", "--takeover")

    discovery_lines = captured["discovery"].splitlines()
    assert f"ℹ️ Target Domain: {TARGET}" in discovery_lines
    assert f"Results view: {local_url}" in discovery_lines
    assert "[*] crt.sh Start Scan..." in discovery_lines
    for subdomain in SUBDOMAINS:
        assert f"[*] Scanning: {subdomain}" in captured[subdomain].splitlines()
    output = "".join(captured.values())
    assert "[+] crt.sh Scan completed: 2 found" in output.splitlines()
    assert "[*] Starting Takeover Detection Scan for 2 subdomains..." in output.splitlines()
    finding = f"{OTHER_HOST} -> Example service (CNAME: unclaimed.example.test)"
    assert f"[!] VULNERABLE: {finding}" in output.splitlines()
    assert "\n".join([
        "✅ A total of 2 found Subdomains",
        "ℹ️ Subdomains Discovered:",
        OTHER_HOST,
        WEB_HOST,
        "",
        "ℹ️ Web Server Discovered:",
        WEB_HOST,
        "",
        "ℹ️ Web Service Details:",
        f"{port_url}: {analysis}",
        "",
        "ℹ️ Port Scan Results:",
        port_url,
        "",
        "ℹ️ Activated Services:",
        OTHER_HOST,
        "",
        f"✅ Path where results are saved: {output_path}",
        "",
        "ℹ️ Takeover Result:",
        finding,
    ]) in captured["final"]
    assert f"{port_url}:80" not in output


@pytest.mark.asyncio
@pytest.mark.parametrize("takeover", [False, True])
async def test_default_view_follows_scan(monkeypatch, tmp_path, capsys, scan, takeover):
    local_url = "http://127.0.0.1:49152/results/"
    output_path = tmp_path / "results.txt"
    snapshots = {}
    view = None
    closed = False

    def start_view(results_view):
        nonlocal view
        view = results_view
        view.url = local_url
        return view

    def close_view(results_view, exc_type, exc_value, traceback):
        nonlocal closed
        closed = True

    def snapshot():
        assert not closed
        return json.loads(view.snapshot())

    async def discover():
        snapshots["discovery"] = snapshot()
        return SUBDOMAINS

    async def identify_services(subdomains, ports, *, concurrency):
        assert subdomains == SUBDOMAINS
        snapshots["web"] = snapshot()
        return WEB_RESULTS

    async def check_takeover(subdomains):
        assert subdomains == SUBDOMAINS
        snapshots["takeover"] = snapshot()
        return []

    def open_browser(url):
        snapshots["browser"] = snapshot()
        return True

    def browser_thread(*, target, args=(), daemon=False, name=None):
        assert daemon
        return Mock(start=lambda: target(*args))

    async def wait_for_exit():
        snapshots["final"] = snapshot()

    browser = Mock(side_effect=open_browser)
    monkeypatch.setattr(subsurfer.ResultsView, "__enter__", start_view)
    monkeypatch.setattr(subsurfer.ResultsView, "__exit__", close_view)
    monkeypatch.setattr(SubSurferController, "collect_subdomains", AsyncMock(side_effect=discover))
    monkeypatch.setattr(SubSurferController, "scan_web_services", AsyncMock(side_effect=identify_services))
    monkeypatch.setattr(SubSurferController, "scan_takeover", AsyncMock(side_effect=check_takeover))
    monkeypatch.setattr(webbrowser, "open", browser)
    monkeypatch.setattr(subsurfer, "Thread", browser_thread)
    monkeypatch.setattr(subsurfer, "wait_for_results_view", wait_for_exit)

    flags = ("--takeover",) if takeover else ()
    await run_cli(monkeypatch, output_path, *flags)

    def stages(snapshot_name):
        return {stage["id"]: stage["status"] for stage in snapshots[snapshot_name]["stages"]}

    browser.assert_called_once_with(local_url)
    assert stages("discovery")["discovery"] == "running"
    assert stages("browser")["discovery"] == "complete"
    assert stages("browser")["web"] == "pending"
    assert snapshots["browser"]["results"]["subdomains"] == sorted(SUBDOMAINS)
    assert stages("web")["web"] == "running"
    assert snapshots["web"]["results"]["subdomains"] == sorted(SUBDOMAINS)
    if takeover:
        assert stages("takeover")["takeover"] == "running"
        assert stages("takeover")["web"] == "complete"
        assert snapshots["takeover"]["results"]["web_services"] == WEB_RESULTS["web_services"]
    else:
        SubSurferController.scan_takeover.assert_not_awaited()
        assert "takeover" not in stages("final")

    final = snapshots["final"]
    assert final["status"] == "complete"
    assert all(status == "complete" for status in stages("final").values())
    assert final["results"]["web_services"] == WEB_RESULTS["web_services"]
    assert final["results"]["cloud_endpoints"] == WEB_RESULTS["cloud_endpoints"]
    assert final["results"]["output_path"] == str(output_path)
    assert closed
    assert capsys.readouterr().out.count(local_url) == len(stages("final")) + 1
    assert WEB_HOST in output_path.read_text(encoding="utf-8")


def test_port_scan_results_display_each_port_once(capsys, tmp_path):
    controller = SubSurferController("example.com", silent=True)
    results = {
        'subdomains': set(),
        'web_servers': set(),
        'web_services': {},
        'enabled_services': set(),
        'all_urls': {
            'example.com': [
                ('https://example.com:80', 80),
                ('https://example.com', 443),
            ],
        },
    }
    expected_urls = ['https://example.com:80', 'https://example.com:443']

    controller.print_results(results)
    terminal_lines = capsys.readouterr().out.splitlines()
    assert [line for line in terminal_lines if line.startswith('https://')] == expected_urls

    controller.print_results(results, output_mode="web")
    assert capsys.readouterr().out.splitlines() == sorted(expected_urls)

    output_path = tmp_path / "results.txt"
    controller.save_results(results, str(output_path))
    saved_lines = output_path.read_text(encoding="utf-8").splitlines()
    assert [line for line in saved_lines if line.startswith('https://')] == expected_urls


@pytest.mark.parametrize('value', ['0', '-1', str(MAX_WEB_CONCURRENCY + 1), '1.5', 'invalid'])
def test_invalid_web_concurrency(value, capsys):
    with pytest.raises(SystemExit) as error:
        create_parser().parse_args(['--web-concurrency', value])

    assert error.value.code == 2
    assert 'argument --web-concurrency' in capsys.readouterr().err


@pytest.mark.asyncio
@pytest.mark.parametrize(('args', 'concurrency'), [
    ([], MAX_WEB_CONCURRENCY),
    (['--web-concurrency', '1'], 1),
])
async def test_web_concurrency_reaches_scanner(monkeypatch, tmp_path, args, concurrency):
    subdomains = {'www.example.com'}
    scan = AsyncMock(return_value={})
    scanner = MagicMock()
    scanner.return_value.__aenter__.return_value.scan = scan
    monkeypatch.setattr(controller, 'WebScanner', scanner)
    monkeypatch.setattr(controller.SubSurferController, 'collect_subdomains', AsyncMock(return_value=subdomains))
    monkeypatch.setattr(sys, 'argv', [
        'subsurfer', '-t', 'example.com', '-pipejson', '-o', str(tmp_path / 'results.txt'), *args
    ])

    await subsurfer.main()

    scanner.assert_called_once_with('example.com', None, 0, True, concurrency=concurrency)
    scan.assert_awaited_once_with(subdomains)
