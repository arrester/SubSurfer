#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
RapidDNS API를 사용하여 서브도메인을 수집하는 스캐너 모듈
"""

import aiohttp
from typing import Set
from bs4 import BeautifulSoup
from rich.console import Console

console = Console()

class RapidDNSScanner:
    """RapidDNS API를 통한 서브도메인 스캐너"""
    
    def __init__(self, domain: str, silent: bool = False):
        """
        Args:
            domain (str): 대상 도메인 (예: example.com)
            silent (bool): 오류 메시지 출력 여부
        """
        self.domain = domain
        self.base_url = "https://rapiddns.io"
        self.subdomains = set()
        self.silent = silent
        
    async def request(self, url: str) -> str:
        """비동기 HTTP 요청 수행"""
        headers = {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        }
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, ssl=False) as response:
                if response.status == 200:
                    return await response.text()
                return ""
                
    async def scan(self) -> Set[str]:
        """
        RapidDNS API를 통해 서브도메인 스캔 수행
        
        Returns:
            Set[str]: 수집된 고유한 서브도메인 목록
        """
        try:
            url = f"{self.base_url}/subdomain/{self.domain}?full=1"
            
            html = await self.request(url)
            if not html:
                return set()
                
            # HTML 파싱 (결과 테이블의 각 셀에서 서브도메인 추출)
            soup = BeautifulSoup(html, 'html.parser')
            for cell in soup.find_all('td'):
                subdomain = cell.get_text(strip=True).lower()
                # *. 로 시작하는 와일드카드 도메인 처리
                if subdomain.startswith('*.'):
                    subdomain = subdomain[2:]
                if subdomain.endswith(f".{self.domain}") or subdomain == self.domain:
                    self.subdomains.add(subdomain)
                    
            return self.subdomains
            
        except Exception as e:
            if not self.silent:
                console.print(f"[bold red][-][/] Error while scanning RapidDNS: {str(e)}")
            return set()
