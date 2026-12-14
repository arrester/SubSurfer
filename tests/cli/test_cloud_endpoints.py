import json
import sys
from unittest.mock import AsyncMock

import pytest

from subsurfer import subsurfer
from subsurfer.core.cli import cli
from subsurfer.core.config import MAX_WEB_CONCURRENCY


CLOUD_ENDPOINTS = [
    {
        'provider': 'AWS',
        'service': 'Amazon S3',
        'endpoint': 'images.s3.amazonaws.com',
        'sources': ['page-link'],
    },
]


@pytest.fixture
def run_scan(monkeypatch, capsys, tmp_path):
    subdomains = {'www.example.com', 'mail.example.com'}
    collect_subdomains = AsyncMock(return_value=subdomains)
    scan_web_services = AsyncMock()
    monkeypatch.setattr(subsurfer.SubSurferController, 'collect_subdomains', collect_subdomains)
    monkeypatch.setattr(subsurfer.SubSurferController, 'scan_web_services', scan_web_services)
    monkeypatch.setattr(subsurfer, 'get_version_notification', lambda: None)
    monkeypatch.setattr(subsurfer, 'print_banner', lambda: None)
    monkeypatch.setattr(cli, 'is_cli_mode', lambda: True)

    async def run(*flags, cloud_endpoints=CLOUD_ENDPOINTS):
        output_path = tmp_path / 'results.txt'
        monkeypatch.setattr(sys, 'argv', [
            'subsurfer', '-t', 'example.com', '-o', str(output_path), *flags,
        ])
        web_results = {
            'web_servers': {'www.example.com'},
            'enabled_services': {'mail.example.com'},
            'all_urls': {'www.example.com': [('https://www.example.com', 443)]},
        }
        if cloud_endpoints is not None:
            web_results['cloud_endpoints'] = cloud_endpoints
        scan_web_services.return_value = web_results

        await subsurfer.main()

        collect_subdomains.assert_awaited_once_with()
        scan_web_services.assert_awaited_once_with(subdomains, None, concurrency=MAX_WEB_CONCURRENCY)
        return capsys.readouterr().out, output_path.read_text(encoding='utf-8')

    return run


@pytest.mark.asyncio
async def test_cloud_endpoints_in_normal_report(run_scan):
    stdout, report = await run_scan('--no-view')

    assert 'Cloud Endpoints Discovered:' in stdout
    assert 'SubSurfer - cloud-endpoints' in report
    for output in (stdout, report):
        assert 'images.s3.amazonaws.com' in output
        assert 'Amazon S3' in output


@pytest.mark.asyncio
async def test_cloud_endpoints_in_json_report(run_scan):
    stdout, report = await run_scan('-pipejson')

    results = json.loads(stdout)
    assert results['cloud_endpoints'] == CLOUD_ENDPOINTS
    assert sorted(results['subdomains']) == ['mail.example.com', 'www.example.com']
    assert 'SubSurfer - cloud-endpoints' in report
    assert 'images.s3.amazonaws.com' in report


@pytest.mark.asyncio
@pytest.mark.parametrize(('flag', 'expected'), [
    ('-pipeweb', ['https://www.example.com:443']),
    ('-pipesub', ['mail.example.com', 'www.example.com']),
    ('-pipeact', ['mail.example.com']),
    ('-pipewsub', ['www.example.com']),
])
async def test_cloud_endpoints_stay_out_of_narrow_pipe_output(run_scan, flag, expected):
    stdout, report = await run_scan(flag)

    assert stdout.splitlines() == expected
    assert 'SubSurfer - cloud-endpoints' in report


@pytest.mark.asyncio
@pytest.mark.parametrize('cloud_endpoints', [[], None])
async def test_cloud_endpoints_can_be_empty_or_missing(run_scan, cloud_endpoints):
    stdout, report = await run_scan('-pipejson', cloud_endpoints=cloud_endpoints)

    assert json.loads(stdout)['cloud_endpoints'] == []
    assert 'SubSurfer - cloud-endpoints' not in report
