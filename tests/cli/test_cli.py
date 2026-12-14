import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

from subsurfer.core.cli.parser import create_parser
from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.controller import controller
from subsurfer.subsurfer import main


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

    await main()

    scanner.assert_called_once_with('example.com', None, 0, True, concurrency=concurrency)
    scan.assert_awaited_once_with(subdomains)
