import json
from http.client import HTTPConnection
from urllib.parse import urlsplit

import pytest

from subsurfer.core.results_view.server import ASSETS, ResultsView


def test_results_are_published_after_each_stage():
    view = ResultsView('example.test')
    initial = json.loads(view.snapshot())
    assert [stage['id'] for stage in initial['stages']] == ['discovery', 'web', 'save']
    assert all(stage['status'] == 'pending' for stage in initial['stages'])

    with view.stage('discovery') as stage:
        stage.data['subdomains'] = {'www.example.test', 'api.example.test'}
        running = json.loads(view.snapshot())
        assert running['stages'][0]['status'] == 'running'
        assert running['results'] == {}

    with view.stage('web') as stage:
        stage.data['all_urls'] = {'www.example.test': [('https://www.example.test', 443)]}
        stage.data['web_services'] = {}
        running = json.loads(view.snapshot())
        assert running['results']['subdomains'] == ['api.example.test', 'www.example.test']
        assert 'web_services' not in running['results']

    with view.stage('save') as stage:
        stage.data['output_path'] = 'results.txt'

    completed = json.loads(view.snapshot())
    assert completed['revision'] == 6
    assert completed['status'] == 'complete'
    assert all(stage['status'] == 'complete' for stage in completed['stages'])
    assert completed['results']['all_urls']['www.example.test'] == [['https://www.example.test', 443]]
    assert completed['results']['web_services'] == {}
    assert completed['results']['output_path'] == 'results.txt'


def test_stage_failure_keeps_prior_results():
    view = ResultsView('example.test', takeover=True)
    with view.stage('discovery') as stage:
        stage.data['subdomains'] = set()
    with pytest.raises(RuntimeError, match='scan failed'):
        with view.stage('web'):
            raise RuntimeError('scan failed')

    state = json.loads(view.snapshot())
    assert state['status'] == 'failed'
    assert [stage['status'] for stage in state['stages']] == ['complete', 'failed', 'pending', 'pending']
    assert state['results'] == {'subdomains': []}


def test_results_http_routes_are_scoped_to_the_view():
    with ResultsView('example.test') as view:
        address = urlsplit(view.url)
        assert address.hostname == '127.0.0.1'
        connection = HTTPConnection(address.hostname, address.port, timeout=2)
        try:
            for path, content_type in {'': ASSETS['index.html'], **ASSETS}.items():
                connection.request('GET', address.path + path)
                response = connection.getresponse()
                assert response.status == 200
                assert response.getheader('Content-Type') == content_type
                assert response.read()

            connection.request('GET', address.path + 'state.json')
            response = connection.getresponse()
            assert response.status == 200
            assert response.getheader('Cache-Control') == 'no-store'
            assert json.loads(response.read())['target'] == 'example.test'

            for path, headers in [('/state.json', {}), (address.path + 'server.py', {}),
                                  (address.path + 'state.json', {'Host': 'example.test'})]:
                connection.request('GET', path, headers=headers)
                response = connection.getresponse()
                assert response.status == 404
                response.read()
        finally:
            connection.close()

    with pytest.raises(ConnectionRefusedError):
        connection.connect()
