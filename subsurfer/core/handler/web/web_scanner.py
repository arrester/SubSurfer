#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
웹 서비스 스캐너 모듈
"""
import asyncio
import aiohttp
import errno
from typing import Any, Dict, Set, List, Tuple, Mapping, Optional
from itertools import chain
import random
import re
from rich.console import Console
import warnings
import socket
from yarl import URL

from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.handler.passive.cloud_endpoints import CloudEndpointDetector
from subsurfer.core.handler.web.request_pacer import HostUnavailable, RequestPacer

# Wappalyzer 로드 시도
try:
    warnings.filterwarnings('ignore', module='Wappalyzer')
    from Wappalyzer import Wappalyzer, WebPage
    HAS_WAPPALYZER = True
except Exception:
    HAS_WAPPALYZER = False

# Wappalyzer 사용 불가 시 webtech fallback
try:
    import webtech
    HAS_WEBTECH = True
except Exception:
    HAS_WEBTECH = False

WEB_REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=2, connect=1)
MAX_WEB_BODY_BYTES = 128 * 1024

_BLOCK_PAGE_TITLE = re.compile(
    r'<title\b[^>]*>\s*(?:access denied|request blocked|too many requests|403 forbidden)\s*</title>',
    re.IGNORECASE,
)
_HTML_PREFIX_SIZE = 8192
_MAX_REDIRECTS = 10


async def _reject_automatic_retry(session, context, params):
    # Each hop has its own paced GET. Stop aiohttp from resending a failed GET within that hop.
    if getattr(context, 'headers_sent', False):
        raise ConnectionResetError(errno.ECONNRESET, 'Web request was interrupted')
    context.headers_sent = True

console = Console()
class WebScanner:
    """웹 서비스 스캐너"""
    
    def __init__(self, domain: str, ports: List[int] = None, verbose: int = 0, silent: bool = False,
                 *, concurrency: int = MAX_WEB_CONCURRENCY):
        """
        Args:
            domain (str): 대상 도메인
            ports (List[int]): 스캔할 포트 목록
            verbose (int): verbose 레벨
            silent (bool): 상태 메시지 출력 여부
            concurrency (int): 동시에 스캔할 최대 서브도메인 수
        """
        if not isinstance(concurrency, int) or not 1 <= concurrency <= MAX_WEB_CONCURRENCY:
            raise ValueError(f"Web concurrency must be an integer from 1 to {MAX_WEB_CONCURRENCY}")

        self.domain = domain
        self.ports = ports  # 포트가 지정된 경우 그대로 사용
        self.default_ports = [80, 443]  # 기본 포트는 별도 저장
        self.verbose = verbose  # verbose 저장
        self.silent = silent  # silent 모드 저장
        self.concurrency = concurrency
        self._pacer = RequestPacer(concurrency)
        self.wappalyzer = None
        self._webtech_task = None
        if HAS_WAPPALYZER:
            try:
                self.wappalyzer = Wappalyzer.latest()
            except Exception:
                pass
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
        ]
        self.web_servers = set()  # 웹 서버로 확인된 서브도메인
        self.enabled_services = set()  # 웹 서버는 아니지만 활성화된 서비스
        self.session = None  # aiohttp 세션
        self.all_urls = {}  # 포트 스캔으로 발견된 모든 URL 저장
        self._cloud_endpoints = CloudEndpointDetector()
        
    async def __aenter__(self):
        """비동기 컨텍스트 매니저 진입"""
        self._pacer = RequestPacer(self.concurrency)
        connector = aiohttp.TCPConnector(ssl=False, limit=self.concurrency)
        trace = aiohttp.TraceConfig()
        trace.on_request_headers_sent.append(_reject_automatic_retry)
        self.session = aiohttp.ClientSession(connector=connector, timeout=WEB_REQUEST_TIMEOUT,
                                             trace_configs=[trace])
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """비동기 컨텍스트 매니저 종료"""
        if self.session:
            await self.session.close()
            
    def _get_random_user_agent(self) -> str:
        """랜덤 User-Agent 반환"""
        return random.choice(self.user_agents)

    def _observe_cloud_response(self, url: str, headers: Mapping[str, str],
                                html: str = '', parsed_html=None) -> None:
        try:
            self._cloud_endpoints.observe_response(url, headers, html=html, parsed_html=parsed_html)
        except Exception:
            # Inventory errors must not change the web service result or trigger a retry.
            pass
        
    async def _read_html(self, response: aiohttp.ClientResponse) -> str:
        try:
            body = await response.content.readexactly(MAX_WEB_BODY_BYTES)
        except asyncio.IncompleteReadError as exc:
            body = exc.partial

        try:
            return body.decode(response.charset or 'utf-8', errors='replace')
        except (LookupError, ValueError):
            return body.decode('utf-8', errors='replace')

    async def _analyze_response(self, response: aiohttp.ClientResponse, html: str,
                                *, is_html: bool) -> Optional[Dict]:
        response_url = str(response.url)
        if self.wappalyzer:
            try:
                webpage = WebPage(response_url, html=html, headers=response.headers)
                analysis = self.wappalyzer.analyze_with_versions_and_categories(webpage)
            except Exception:
                if not HAS_WEBTECH:
                    raise
            else:
                self._observe_cloud_response(response_url, response.headers, html, webpage.parsed_html)
                return analysis

        if HAS_WEBTECH and is_html:
            if self._webtech_task is None:
                self._webtech_task = asyncio.create_task(
                    asyncio.to_thread(webtech.WebTech, options={'json': True})
                )
            detector = await self._webtech_task
            target = webtech.target.Target()
            target.data.update(
                url=response_url,
                html=html,
                headers=webtech.utils.dict_from_caseinsensitivedict(response.headers),
                cookies={name: cookie.value for name, cookie in response.cookies.items()},
            )
            target.parse_html_page()
            self._observe_cloud_response(response_url, response.headers, html)
            return self._parse_webtech_report(detector.perform(target))

        if not self.wappalyzer and not HAS_WEBTECH:
            self._observe_cloud_response(response_url, response.headers)
            return {}

        return None

    async def _probe(self, url: URL) -> Optional[Dict]:
        headers = None
        if not self.wappalyzer:
            user_agent = webtech.webtech.default_user_agent() if HAS_WEBTECH else self._get_random_user_agent()
            headers = {'User-Agent': user_agent}

        for _ in range(_MAX_REDIRECTS):
            host = url.host
            if not host:
                return None
            async with self._pacer.request(host):
                async with self.session.get(str(url), headers=headers, allow_redirects=False) as response:
                    status = response.status
                    challenge = response.headers.get('cf-mitigated', '').lower() == 'challenge'
                    if status in (403, 429) or challenge:
                        self._pacer.record_signal(host, immediate=status == 429 or challenge)
                        self._observe_cloud_response(str(response.url), response.headers)
                        return {}

                    location = response.headers.get('Location') or response.headers.get('URI')
                    if status in (301, 302, 303, 307, 308) and location:
                        self._observe_cloud_response(str(response.url), response.headers)
                        url = URL(str(response.url)).join(URL(location))
                        if url.scheme not in ('http', 'https'):
                            return None
                        continue

                    is_html = response.headers.get('Content-Type', '').lower().startswith('text/html')
                    html = ''
                    if self.wappalyzer or (HAS_WEBTECH and is_html):
                        html = await self._read_html(response)
                    elif is_html:
                        prefix = await response.content.read(_HTML_PREFIX_SIZE)
                        html = prefix.decode(errors='replace')

                    if _BLOCK_PAGE_TITLE.search(html[:_HTML_PREFIX_SIZE]):
                        self._pacer.record_signal(host, immediate=True)
                        self._observe_cloud_response(str(response.url), response.headers)
                        return {}

                    if status < 500:
                        self._pacer.record_response()
            return await self._analyze_response(response, html, is_html=is_html)

        return None

    async def check_web_server(self, subdomain: str, port: int = None) -> Tuple[bool, str, Dict]:
        """웹 서버 여부 확인"""
        for protocol in ('https', 'http'):
            url = f"{protocol}://{subdomain}"
            if port and port not in self.default_ports:
                url = f"{url}:{port}"

            try:
                analysis = await self._probe(URL(url))
            except HostUnavailable:
                break
            except Exception as error:
                if (isinstance(error, (ConnectionResetError, aiohttp.ServerDisconnectedError)) or
                        getattr(error, 'errno', None) == errno.ECONNRESET):
                    self._pacer.record_signal()
                continue

            if analysis is not None:
                if port:
                    self.all_urls.setdefault(subdomain, []).append((url, port))
                return True, url, analysis

        return False, "", {}

    def _parse_webtech_report(self, report: dict) -> Dict:
        """webtech 결과를 Wappalyzer 형식으로 변환"""
        analysis = {}
        if isinstance(report, dict) and 'tech' in report:
            for tech in report['tech']:
                name = tech.get('name', '')
                version = tech.get('version', None)
                if name:
                    analysis[name] = {
                        'versions': [version] if version else [],
                        'categories': []
                    }
        return analysis
        
    def _is_host_active(self, subdomain: str) -> bool:
        """호스트 활성화 여부 확인"""
        try:
            socket.gethostbyname(subdomain)
            return True
        except socket.gaierror:
            return False
            
    async def scan_subdomain(self, subdomain: str) -> Dict[str, Dict]:
        """서브도메인의 모든 포트에 대한 스캔"""
        web_services = {}
        scan_ports = self.ports if self.ports else self.default_ports
        
        if self.verbose and not self.silent:
            console.print(f"[bold blue][*][/] Scanning ports for {subdomain}: {scan_ports}")
        
        default_result = None
        for port in scan_ports:
            if self._pacer.is_blocked(subdomain):
                break
            # Ports 80 and 443 use the same HTTPS/HTTP URL pair.
            if port in self.default_ports and default_result is not None:
                is_web, url, analysis = default_result
                if is_web:
                    self.all_urls.setdefault(subdomain, []).append((url, port))
            else:
                is_web, url, analysis = await self.check_web_server(subdomain, port)
                if port in self.default_ports:
                    default_result = is_web, url, analysis
            if is_web:
                self.web_servers.add(subdomain)
                web_services[url] = analysis
                
        if not web_services and await asyncio.to_thread(self._is_host_active, subdomain):
            self.enabled_services.add(subdomain)
            
        return web_services
        
    async def scan(self, subdomains: Set[str]) -> Dict[str, Any]:
        """모든 서브도메인 스캔"""
        self._pacer = RequestPacer(self.concurrency)
        web_services = {}
        self._cloud_endpoints.observe_dns(chain((self.domain,), subdomains))
        pending_subdomains = iter(subdomains)

        async def scan_worker():
            """공유 이터레이터에서 다음 서브도메인을 가져와 스캔"""
            for subdomain in pending_subdomains:
                try:
                    if not self.silent:
                        console.print(f"[bold blue][*][/] [white]Scanning: {subdomain}[/]")
                    web_services.update(await self.scan_subdomain(subdomain))
                except Exception as e:
                    if not self.silent:
                        console.print(f"[bold red][-][/] [white]{subdomain} Error during scanning: {str(e)}[/]")

        worker_count = min(self.concurrency, len(subdomains))
        if worker_count == 1:
            await scan_worker()
        elif worker_count > 1:
            await asyncio.gather(*(scan_worker() for _ in range(worker_count)))

        return {
            'web_services': web_services,
            'web_servers': self.web_servers,
            'enabled_services': self.enabled_services,
            'all_urls': self.all_urls,  # 포트 스캔 결과 포함
            'cloud_endpoints': self._cloud_endpoints.get_results(),
        }
