import pytest
import aiohttp
from aioresponses import aioresponses

from subsurfer.core.handler.passive.rapiddns import RapidDNSScanner
from subsurfer.core.handler.passive_handler import PassiveHandler

TEST_DOMAIN = "example.com"
RAPIDDNS_URL = f"https://rapiddns.io/subdomain/{TEST_DOMAIN}?full=1"

# RapidDNS 결과 페이지와 동일한 구조의 테이블 HTML
RAPIDDNS_HTML = """<html><body>
<table id="example" class="table table-striped">
<thead><tr><th>Subdomain</th><th>IP</th><th>Type</th></tr></thead>
<tbody>
<tr><td>www.example.com</td><td>93.184.216.34</td><td>A</td></tr>
<tr><td>mail.example.com</td><td>93.184.216.35</td><td>A</td></tr>
<tr><td>WWW2.EXAMPLE.COM</td><td>93.184.216.36</td><td>A</td></tr>
<tr><td>*.foo.example.com</td><td>93.184.216.37</td><td>A</td></tr>
<tr><td>www.example.com</td><td>93.184.216.34</td><td>A</td></tr>
<tr><td>www.other-domain.com</td><td>1.2.3.4</td><td>A</td></tr>
<tr><td>93.184.216.34</td><td>93.184.216.34</td><td>A</td></tr>
</tbody>
</table>
</body></html>"""


@pytest.mark.asyncio
async def test_rapiddns_scanner_parses_subdomains():
    """RapidDNS HTML 응답에서 서브도메인 추출 테스트"""
    scanner = RapidDNSScanner(TEST_DOMAIN)
    with aioresponses() as mocked:
        mocked.get(RAPIDDNS_URL, status=200, body=RAPIDDNS_HTML)
        results = await scanner.scan()

    assert isinstance(results, set)
    # 대상 도메인의 서브도메인만 수집 (와일드카드 제거, 소문자, 중복 제거)
    assert results == {
        "www.example.com",
        "mail.example.com",
        "www2.example.com",
        "foo.example.com",
    }
    assert all(isinstance(subdomain, str) for subdomain in results)


@pytest.mark.asyncio
async def test_rapiddns_scanner_repeated_scan_same_result():
    """동일 스캐너 재호출 시에도 동일한 결과 반환 테스트"""
    scanner = RapidDNSScanner(TEST_DOMAIN)
    with aioresponses() as mocked:
        mocked.get(RAPIDDNS_URL, status=200, body=RAPIDDNS_HTML)
        first = await scanner.scan()
        mocked.get(RAPIDDNS_URL, status=200, body=RAPIDDNS_HTML)
        second = await scanner.scan()

    assert first == second


@pytest.mark.asyncio
async def test_rapiddns_scanner_http_error():
    """HTTP 오류 응답 시 빈 set 반환 테스트"""
    scanner = RapidDNSScanner(TEST_DOMAIN)
    with aioresponses() as mocked:
        mocked.get(RAPIDDNS_URL, status=404)
        results = await scanner.scan()

    assert isinstance(results, set)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_rapiddns_scanner_empty_body():
    """빈 응답 본문에 대해 빈 set 반환 테스트"""
    scanner = RapidDNSScanner(TEST_DOMAIN)
    with aioresponses() as mocked:
        mocked.get(RAPIDDNS_URL, status=200, body="")
        results = await scanner.scan()

    assert isinstance(results, set)
    assert len(results) == 0


@pytest.mark.asyncio
async def test_rapiddns_scanner_connection_error():
    """연결 오류 발생 시 빈 set 반환 테스트"""
    scanner = RapidDNSScanner(TEST_DOMAIN)
    with aioresponses() as mocked:
        mocked.get(RAPIDDNS_URL, exception=aiohttp.ClientConnectionError("connection failed"))
        results = await scanner.scan()

    assert isinstance(results, set)
    assert len(results) == 0


def test_rapiddns_registered_in_passive_handler():
    """PassiveHandler에 RapidDNS 스캐너가 등록되어 있는지 테스트"""
    handler = PassiveHandler(TEST_DOMAIN, silent=True)

    names = [name for name, _ in handler.scanners]
    assert "RapidDNS" in names

    registered = [scanner for _, scanner in handler.scanners if isinstance(scanner, RapidDNSScanner)]
    assert len(registered) == 1
    assert registered[0].domain == TEST_DOMAIN
