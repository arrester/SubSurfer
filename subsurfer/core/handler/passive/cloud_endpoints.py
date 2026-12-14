#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""이미 수집된 DNS 및 웹 응답에서 클라우드 엔드포인트를 식별한다."""

import re
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple
from urllib.parse import unquote, urljoin, urlsplit

from bs4 import BeautifulSoup

DNS_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
DNS_NAME = rf'{DNS_LABEL}(?:\.{DNS_LABEL})*'
AWS_REGION = r'[a-z]{2}(?:-[a-z0-9]+)+-\d+'
S3_HOST = re.compile(
    rf'(?:(?P<bucket>{DNS_NAME})\.)?'
    rf'(?P<service>s3-website[.-]{AWS_REGION}|s3(?:[.-]{AWS_REGION}|'
    rf'\.dualstack\.{AWS_REGION}|-accelerate(?:\.dualstack)?|'
    rf'-fips(?:\.dualstack)?\.{AWS_REGION})?)\.amazonaws\.com(?:\.cn)?'
)
S3_BUCKET = re.compile(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]')
GCS_HOST = re.compile(rf'(?:(?P<bucket>{DNS_NAME})\.)?storage\.googleapis\.com')
GCS_BUCKET = re.compile(r'[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]')
GCS_API_PATH = re.compile(r'^/(?:(?:upload|download)/)?storage/v1(?:/b/([^/]+))?(?:/|$)')

AZURE_ACCOUNT = r'[a-z0-9]{3,24}(?:-secondary)?'
AZURE_STORAGE_DOMAIN = r'(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)'
SERVICE_HOSTS = (
    ('Azure', 'Azure Blob Storage', re.compile(
        rf'{AZURE_ACCOUNT}(?:\.blob\.core\.{AZURE_STORAGE_DOMAIN}|\.z\d+\.blob\.storage\.azure\.net)'
    )),
    ('Azure', 'Azure Storage Static Website', re.compile(
        rf'{AZURE_ACCOUNT}(?:(?:\.z\d+)?\.web\.core\.{AZURE_STORAGE_DOMAIN}|\.z\d+\.web\.storage\.azure\.net)'
    )),
    ('AWS', 'Amazon CloudFront', re.compile(rf'{DNS_LABEL}\.cloudfront\.net')),
    ('Azure', 'Azure App Service', re.compile(rf'{DNS_LABEL}(?:\.[a-z0-9]+-\d{{2}})?\.azurewebsites\.net')),
    ('Google Cloud', 'Cloud Run', re.compile(rf'{DNS_LABEL}(?:\.{DNS_LABEL})?\.run\.app')),
)

Endpoint = Tuple[str, str, str]


def _bucket_endpoint(host: str, bucket: str, pattern: re.Pattern) -> str:
    """경로에 버킷 이름이 있으면 객체 경로 없이 엔드포인트를 반환한다."""
    bucket = unquote(bucket)
    if pattern.fullmatch(bucket) and all(0 < len(label) <= 63 for label in bucket.split('.')):
        return f'{host}/{bucket}'
    return host


def _classify(host: str, path: str) -> Optional[Endpoint]:
    s3 = S3_HOST.fullmatch(host)
    if s3:
        endpoint = host
        if path.startswith('/') and not s3['bucket'] and not s3['service'].startswith(('s3-website', 's3-accelerate')):
            endpoint = _bucket_endpoint(host, path.split('/', 2)[1], S3_BUCKET)
        return 'AWS', 'Amazon S3', endpoint

    gcs = GCS_HOST.fullmatch(host)
    if gcs or host == 'storage.cloud.google.com':
        endpoint = host
        if path.startswith('/') and (not gcs or not gcs['bucket']):
            bucket = path.split('/', 2)[1]
            if gcs:
                api_path = GCS_API_PATH.match(path)
                if api_path:
                    bucket = api_path[1] or ''
                elif path in ('/batch', '/batch/') or path.startswith('/batch/storage/'):
                    bucket = ''
            endpoint = _bucket_endpoint(host, bucket, GCS_BUCKET)
        return 'Google Cloud', 'Google Cloud Storage', endpoint

    for provider, service, pattern in SERVICE_HOSTS:
        if pattern.fullmatch(host):
            return provider, service, host
    return None


class CloudEndpointDetector:
    """수집된 참조를 분류하고 엔드포인트별로 출처를 합친다."""

    def __init__(self):
        self.endpoints: Dict[Endpoint, Set[str]] = {}

    def _observe(self, host: str, path: str, source: str) -> None:
        endpoint = _classify(host.lower().removesuffix('.'), path)
        if endpoint:
            self.endpoints.setdefault(endpoint, set()).add(source)

    def observe_dns(self, names: Iterable[str]) -> None:
        for name in names:
            self._observe(name.strip(), '', 'dns')

    def _observe_url(self, url: str, source: str, base_url: str = '') -> None:
        try:
            parts = urlsplit(urljoin(base_url, url.strip()))
            if parts.scheme in ('http', 'https') and parts.hostname and '\\' not in parts.netloc:
                self._observe(parts.hostname, parts.path, source)
        except ValueError:
            pass

    def observe_response(self, url: str, headers: Mapping[str, str], html: str = '',
                         parsed_html: Optional[BeautifulSoup] = None) -> None:
        self._observe_url(url, 'response-url')
        for name, value in headers.items():
            name = name.lower()
            if name in ('location', 'content-location'):
                self._observe_url(value, 'response-header', url)
            elif name == 'link':
                for link in re.findall(r'<([^<>]+)>', value):
                    self._observe_url(link, 'response-header', url)

        if parsed_html is None:
            if not html:
                return
            parsed_html = BeautifulSoup(html, 'html.parser')

        base_url = url
        base = parsed_html.find('base', href=True)
        if base:
            try:
                base_url = urljoin(url, base['href'])
            except ValueError:
                pass

        for tag in parsed_html.select('[href], [src], [action], [poster]'):
            for attr in ('href', 'src', 'action', 'poster'):
                link = tag.get(attr)
                if link:
                    self._observe_url(link, 'page-link', url if tag.name == 'base' else base_url)

    def get_results(self) -> List[Dict]:
        return [
            {'provider': provider, 'service': service, 'endpoint': endpoint, 'sources': sorted(sources)}
            for (provider, service, endpoint), sources in sorted(self.endpoints.items())
        ]
