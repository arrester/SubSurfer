#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
웹 서비스 스캐너 모듈
"""
import asyncio
import aiohttp
from typing import Any, Dict, Set, List, Tuple, Mapping
from itertools import chain
import random
from rich.console import Console
import warnings
import socket

from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.handler.passive.cloud_endpoints import CloudEndpointDetector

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

if HAS_WEBTECH:
    class _WebTechWithCloudEvidence(webtech.WebTech):
        def __init__(self, observe_response):
            super().__init__(options={'json': True})
            self._observe_response = observe_response

        def perform(self, target):
            try:
                data = target.data
                headers = {name: value[0] for name, value in data['headers'].items()}
                self._observe_response(data['url'], headers, data['html'])
            except (AttributeError, KeyError, TypeError):
                pass
            return super().perform(target)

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
        self.wappalyzer = None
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
        connector = aiohttp.TCPConnector(ssl=False)  # SSL 검증 비활성화
        self.session = aiohttp.ClientSession(connector=connector)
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
        
    async def check_web_server(self, subdomain: str, port: int = None) -> Tuple[bool, str, Dict]:
        """웹 서버 여부 확인"""
        headers = {'User-Agent': self._get_random_user_agent()}
        protocols = ['https', 'http']

        for protocol in protocols:
            url = f"{protocol}://{subdomain}"
            if port and port not in [80, 443]:
                url = f"{url}:{port}"

            # Wappalyzer 우선 시도
            if self.wappalyzer:
                try:
                    webpage = await WebPage.new_from_url_async(
                        url,
                        verify=False,
                        timeout=2,
                        aiohttp_client_session=self.session
                    )
                    analysis = self.wappalyzer.analyze_with_versions_and_categories(webpage)
                    self._observe_cloud_response(
                        webpage.url, webpage.headers, webpage.html, webpage.parsed_html
                    )
                    if port:
                        self.all_urls[subdomain] = self.all_urls.get(subdomain, [])
                        self.all_urls[subdomain].append((url, port))
                    return True, url, analysis
                except Exception:
                    pass

            # Wappalyzer 사용 불가 또는 실패 시 webtech fallback
            if HAS_WEBTECH:
                try:
                    wt = _WebTechWithCloudEvidence(self._observe_cloud_response)
                    report = wt.start_from_url(url)
                    analysis = self._parse_webtech_report(report)
                    if port:
                        self.all_urls[subdomain] = self.all_urls.get(subdomain, [])
                        self.all_urls[subdomain].append((url, port))
                    return True, url, analysis
                except Exception:
                    pass

            # Wappalyzer, webtech 모두 사용 불가 시 HTTP 연결 여부만 확인
            if not self.wappalyzer and not HAS_WEBTECH:
                try:
                    async with self.session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=2), ssl=False) as resp:
                        if resp.status:
                            for redirect in resp.history:
                                self._observe_cloud_response(str(redirect.url), redirect.headers)
                            self._observe_cloud_response(str(resp.url), resp.headers)
                            if port:
                                self.all_urls[subdomain] = self.all_urls.get(subdomain, [])
                                self.all_urls[subdomain].append((url, port))
                            return True, url, {}
                except Exception:
                    pass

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
        
        for port in scan_ports:
            is_web, url, analysis = await self.check_web_server(subdomain, port)
            if is_web:
                self.web_servers.add(subdomain)
                web_services[url] = analysis
                
        if not web_services and self._is_host_active(subdomain):
            self.enabled_services.add(subdomain)
            
        return web_services
        
    async def scan(self, subdomains: Set[str]) -> Dict[str, Any]:
        """모든 서브도메인 스캔"""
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
