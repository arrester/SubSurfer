from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from bs4 import BeautifulSoup
from requests.structures import CaseInsensitiveDict

from subsurfer.core.handler.web import web_scanner


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)
    scanner = web_scanner.WebScanner('example.test', ports=[443], silent=True)
    scanner.session = SimpleNamespace(get=Mock())
    monkeypatch.setattr(scanner, '_is_host_active', Mock(return_value=False))
    return scanner


@pytest.mark.asyncio
async def test_wappalyzer_adds_inventory_from_dns_and_existing_response(scanner, monkeypatch):
    html = '<script src="https://storage.googleapis.com/archive-assets/script.js"></script>'
    webpage = SimpleNamespace(
        url='https://redirected-assets.s3.amazonaws.com/',
        headers={'Link': '<https://inventoryacct.blob.core.windows.net>; rel="preconnect"'},
        html=html,
        parsed_html=BeautifulSoup(html, 'html.parser'),
    )
    fetch = AsyncMock(return_value=webpage)
    monkeypatch.setattr(web_scanner, 'WebPage', SimpleNamespace(new_from_url_async=fetch), raising=False)
    analysis = {'Example': {'versions': [], 'categories': []}}
    scanner.wappalyzer = SimpleNamespace(analyze_with_versions_and_categories=Mock(return_value=analysis))

    subdomain = 'dns-assets.s3.amazonaws.com'
    results = await scanner.scan({subdomain})

    assert results['web_services'] == {f'https://{subdomain}': analysis}
    assert results['web_servers'] == {subdomain}
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'dns-assets.s3.amazonaws.com': ['dns'],
        'redirected-assets.s3.amazonaws.com': ['response-url'],
        'inventoryacct.blob.core.windows.net': ['response-header'],
        'storage.googleapis.com/archive-assets': ['page-link'],
    }
    fetch.assert_awaited_once_with(
        f'https://{subdomain}', verify=False, timeout=2, aiohttp_client_session=scanner.session
    )
    scanner.session.get.assert_not_called()
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
async def test_webtech_uses_existing_request_for_cloud_inventory(scanner, monkeypatch):
    if not hasattr(web_scanner, 'webtech'):
        pytest.skip('WebTech is unavailable')
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', True)

    def initialize(instance, options):
        instance.timeout = 10
        instance.USER_AGENT = 'SubSurfer test'
        instance.auto_fallback = False

    monkeypatch.setattr(web_scanner.webtech.WebTech, '__init__', initialize)
    monkeypatch.setattr(
        web_scanner.webtech.WebTech, 'perform',
        lambda instance, target: {'tech': [{'name': 'Example', 'version': '1.0'}]},
    )
    fetch = Mock(return_value=SimpleNamespace(
        headers=CaseInsensitiveDict({
            'Content-Type': 'text/html',
            'Content-Location': 'https://staticacct.blob.core.windows.net',
        }),
        text='<a href="https://published-assets.s3.amazonaws.com/item">File</a>',
        cookies={},
    ))
    monkeypatch.setattr(web_scanner.webtech.target, 'get', fetch)

    results = await scanner.scan({'site.example.test'})

    assert results['web_services'] == {
        'https://site.example.test': {'Example': {'versions': ['1.0'], 'categories': []}}
    }
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'published-assets.s3.amazonaws.com': ['page-link'],
        'staticacct.blob.core.windows.net': ['response-header'],
    }
    fetch.assert_called_once_with(
        'https://site.example.test', headers={'User-Agent': 'SubSurfer test'},
        cookies={}, verify=False, allow_redirects=True, timeout=10,
    )
    scanner.session.get.assert_not_called()
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
async def test_http_fallback_uses_headers_without_reading_body(scanner):
    response = SimpleNamespace(
        status=200,
        url='https://site.example.test',
        headers={'Link': '<https://storage.googleapis.com/public-assets/img.png>; rel="preload"'},
        history=(SimpleNamespace(
            url='https://site.example.test/old',
            headers={'Link': '<https://redirect-assets.s3.amazonaws.com>; rel="preconnect"'},
        ),),
        text=AsyncMock(),
    )
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))

    results = await scanner.scan({'site.example.test'})

    assert results['web_services'] == {'https://site.example.test': {}}
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'redirect-assets.s3.amazonaws.com': ['response-header'],
        'storage.googleapis.com/public-assets': ['response-header'],
    }
    scanner.session.get.assert_called_once()
    response.text.assert_not_awaited()
    scanner._is_host_active.assert_not_called()
