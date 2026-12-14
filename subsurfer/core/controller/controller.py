#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
SubSurfer Controller Module
"""

import asyncio
from contextlib import nullcontext
from typing import Set, Dict, Any, List, Optional, Tuple
from datetime import datetime
from urllib.parse import urlsplit
import os

from subsurfer.core.cli.cli import console, print_status
from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.handler.passive_handler import PassiveHandler
from subsurfer.core.handler.active_handler import ActiveHandler
from subsurfer.core.handler.web.web_scanner import WebScanner
from subsurfer.core.handler.takeover.takeover_handler import TakeoverHandler
from subsurfer.core.results_view.server import ResultsView, StageResult

class SubSurferController:
    """SubSurfer 메인 컨트롤러"""
    
    def __init__(self, target: str, verbose: int = 0, active: bool = False, silent: bool = False):
        """
        Args:
            target (str): 대상 도메인 (예: example.com)
            verbose (int): verbose 레벨
            active (bool): 액티브 스캔 여부
            silent (bool): 상태 메시지 출력 여부
        """
        self.target = target
        self.verbose = verbose
        self.active = active
        self.silent = silent
        self.passive_handler = PassiveHandler(target, silent=silent)
        self.active_handler = ActiveHandler(target, silent=silent)
        self.takeover_handler = TakeoverHandler(target, silent=silent)
        self.ports = None

    @staticmethod
    def _format_port_scan_url(url: str, port: int) -> str:
        parsed_url = urlsplit(url)
        if parsed_url.port is not None:
            return url
        return parsed_url._replace(netloc=f"{parsed_url.netloc}:{port}").geturl()
        
    def get_output_path(self, user_path: str = None) -> str:
        """결과 저장 경로 생성
        
        Args:
            user_path (str, optional): 사용자가 지정한 저장 경로
        """
        timestamp = datetime.now().strftime('%Y-%m-%d-%H-%M')
        filename = f"subsurfer_{self.target}_{timestamp}.txt"
        
        if user_path:
            # 사용자가 지정한 경로 사용
            if os.path.isdir(user_path):
                # 디렉토리가 지정된 경우
                return os.path.join(user_path, filename)
            else:
                # 파일명까지 지정된 경우
                return user_path
        else:
            # 기본 results 디렉토리 사용
            results_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'results')
            if not os.path.exists(results_dir):
                os.makedirs(results_dir)
            return os.path.join(results_dir, filename)
        
    def save_results(self, results: Dict[str, Any], output_path: str) -> bool:
        """결과 저장"""
        try:
            os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
            
            with open(output_path, "w", encoding="utf-8") as f:
                # 서브도메인 목록
                f.write("SubSurfer - subdomain\n")
                for subdomain in sorted(results['subdomains']):
                    f.write(f"{subdomain}\n")
                f.write("\n")
                
                # 웹 서버 목록
                f.write("SubSurfer - subdomain-webserver\n")
                for subdomain in sorted(results['web_servers']):
                    f.write(f"{subdomain}\n")
                f.write("\n")
                
                # 웹 서비스 상세 정보
                if results['web_services']:
                    f.write("SubSurfer - webservice-details\n")
                    for url, analysis in sorted(results['web_services'].items()):
                        f.write(f"{url}: {analysis}\n")
                    f.write("\n")
                
                # 포트 스캔 결과
                if 'all_urls' in results and results['all_urls']:
                    f.write("SubSurfer - subdomain-webserver-portscan\n")
                    for _, urls in sorted(results['all_urls'].items()):
                        for url, port in urls:
                            f.write(f"{self._format_port_scan_url(url, port)}\n")
                    f.write("\n")
                
                # 웹 서버는 아니지만 활성화된 서비스 목록
                if results['enabled_services']:
                    f.write("SubSurfer - subdomain-notweb-but-enable\n")
                    for subdomain in sorted(results['enabled_services']):
                        f.write(f"{subdomain}\n")
                    f.write("\n")

                if results.get('cloud_endpoints'):
                    f.write("SubSurfer - cloud-endpoints\n")
                    for finding in results['cloud_endpoints']:
                        sources = ', '.join(finding['sources'])
                        f.write(f"{finding['endpoint']} ({finding['service']}, {sources})\n")
                    f.write("\n")

                # Takeover 취약점이 있는 서브도메인
                if results.get('vulnerable_takeover'):
                    f.write("SubSurfer - vulnerable-takeover\n")
                    for vuln in results['vulnerable_takeover']:
                        f.write(f"{vuln['domain']} -> {vuln['service']} (CNAME: {vuln['cname']})\n")
            return True
                
        except Exception as e:
            console.print(f"[bold red][-][/] Error occurred while saving results: {str(e)}")
            return False

    async def run_scan(self, ports: List[int] = None, takeover: bool = False,
                       output: str = None, view: Optional[ResultsView] = None,
                       *, web_concurrency: int = MAX_WEB_CONCURRENCY
                       ) -> Tuple[Dict[str, Any], Optional[str]]:
        """Run the scan stages and optionally publish each stage to the results view."""
        def stage(stage_id):
            return view.stage(stage_id) if view is not None else nullcontext(StageResult())

        with stage('discovery') as discovery:
            subdomains = await self.collect_subdomains()
            discovery.data['subdomains'] = subdomains

        with stage('web') as web:
            services = await self.scan_web_services(subdomains, ports, concurrency=web_concurrency)
            web.data.update({
                'web_services': services.get('web_services', {}),
                'web_servers': services.get('web_servers', set()),
                'enabled_services': services.get('enabled_services', set()),
                'all_urls': services.get('all_urls', {}),
                'cloud_endpoints': services.get('cloud_endpoints', []),
            })

        vulnerable_domains = []
        if takeover:
            with stage('takeover') as detection:
                vulnerable_domains = await self.scan_takeover(subdomains)
                detection.data['vulnerable_takeover'] = vulnerable_domains

        results = {**discovery.data, **web.data, 'vulnerable_takeover': vulnerable_domains}
        with stage('save') as saved:
            output_path = self.get_output_path(output)
            if self.save_results(results, output_path):
                saved.data['output_path'] = output_path
            else:
                saved.failed = True
                output_path = None

        return results, output_path
        
    async def collect_subdomains(self) -> Set[str]:
        """서브도메인 수집 실행"""
        if self.active:
            # 액티브와 패시브 스캔 모두 실행
            results = await asyncio.gather(
                self.passive_handler.collect(),
                self.active_handler.collect()
            )
            return results[0].union(results[1])
        else:
            # 패시브 스캔만 실행
            return await self.passive_handler.collect()
        
    def print_results(self, results_dict: Dict, output_mode: str = None, output_path: str = None) -> None:
        """결과 출력"""
        # 파이프라인 모드일 때는 결과만 출력
        if output_mode:
            if output_mode == "web":
                # 웹 서버 포트스캔 결과만 출력
                web_urls = []
                all_urls = results_dict.get('all_urls', {})
                for urls in all_urls.values():
                    for url, port in urls:
                        web_urls.append(self._format_port_scan_url(url, port))
                
                if web_urls:
                    for url in sorted(web_urls):
                        print(url)
                else:
                    # 포트스캔 결과가 없으면 웹 서버로 확인된 서브도메인만 출력
                    web_servers = results_dict.get('web_servers', set())
                    if web_servers:
                        for subdomain in sorted(web_servers):
                            print(f"https://{subdomain}")
                            
            elif output_mode == "sub":
                # 서브도메인 결과만 출력
                for subdomain in sorted(results_dict['subdomains']):
                    print(subdomain)
                
            elif output_mode == "act":
                # 웹 서버가 아니지만 활성화된 서브도메인만 출력
                enabled_services = results_dict.get('enabled_services', set())
                if enabled_services:
                    for subdomain in sorted(enabled_services):
                        print(subdomain)
                    
            elif output_mode == "wsub":
                # 웹 서버로 확인된 서브도메인만 출력
                web_servers = results_dict.get('web_servers', set())
                if web_servers:
                    for subdomain in sorted(web_servers):
                        print(subdomain)
            return

        # 일반 모드일 때는 기존 출력 유지
        print_status(f"A total of {len(results_dict['subdomains'])} found Subdomains", "success")
        
        # 서브도메인 목록 출력
        if results_dict['subdomains']:
            print_status("Subdomains Discovered:", "info")
            for subdomain in sorted(results_dict['subdomains']):
                console.print(f"[cyan]{subdomain}[/]")
        
        # 웹 서버 목록 출력
        if results_dict['web_servers']:
            print("")
            print_status("Web Server Discovered:", "info")
            for server in sorted(results_dict['web_servers']):
                console.print(f"[cyan]{server}[/]")
        
        # 웹 서비스 상세 정보 출력
        if results_dict.get('web_services'):
            print("")
            print_status("Web Service Details:", "info")
            for url, analysis in sorted(results_dict['web_services'].items()):
                console.print(f"[cyan]{url}[/]: {analysis}")
        
        # 포트 스캔 결과 출력
        if results_dict.get('all_urls'):
            print("")
            print_status("Port Scan Results:", "info")
            for _, urls in sorted(results_dict['all_urls'].items()):
                for url, port in urls:
                    console.print(f"[cyan]{self._format_port_scan_url(url, port)}[/]")
        
        # 활성화된 서비스 출력
        if results_dict['enabled_services']:
            print("")
            print_status("Activated Services:", "info")
            for service in sorted(results_dict['enabled_services']):
                console.print(f"[cyan]{service}[/]")

        if results_dict.get('cloud_endpoints'):
            print("")
            print_status("Cloud Endpoints Discovered:", "info")
            for finding in results_dict['cloud_endpoints']:
                sources = ', '.join(finding['sources'])
                console.print(f"[cyan]{finding['endpoint']}[/] ({finding['service']}, {sources})")

        if output_path:
            print("")
            print_status(f"Path where results are saved: {output_path}", "success")

    def set_ports(self, ports: List[int]) -> None:
        """포트 범위 설정"""
        self.ports = ports
    
    def get_fast_ports(self) -> List[int]:
        """빠른 포트 스캔용 포트 목록 반환"""
        return [80,81,82,3000,3001,3002,5000,5001,5002,7000,7070,8000,8001,8002,8080,8081,8082,8443,8888,9000,9001,9002,9080,9090]
        
    async def scan_web_services(
        self, subdomains: Set[str], ports: List[int] = None, *, concurrency: int = MAX_WEB_CONCURRENCY
    ) -> Dict:
        """웹 서비스 스캔"""
        async with WebScanner(self.target, ports, self.verbose, self.silent, concurrency=concurrency) as scanner:
            return await scanner.scan(subdomains)
    
    async def scan_takeover(self, subdomains: Set[str]) -> List[Dict]:
        """서브도메인 takeover 취약점 스캔"""
        return await self.takeover_handler.scan(subdomains)

    def parse_ports(self, port_range: str = None) -> List[int]:
        """포트 범위 파싱"""
        if not port_range:
            # default port list (ref: nmap)
            return [1,3,4,6,7,9,13,17,19,20,21,22,23,24,25,26,30,32,33,37,42,43,49,53,70,79,80,81,82,83,84,85,88,89,90,99,100,106,109,110,111,113,119,125,135,139,143,144,146,161,163,179,199,211,212,222,254,255,256,259,264,280,301,306,311,340,366,389,406,407,416,417,425,427,443,444,445,458,464,465,481,497,500,512,513,514,515,524,541,543,544,545,548,554,555,563,587,593,616,617,625,631,636,646,648,666,667,668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800,801,808,843,873,880,888,898,900,901,902,903,911,912,981,987,990,992,993,995,999,1000,1001,1002,1007,1009,1010,1011,1021,1022,1023,1024,1025,1026,1027,1028,1029,1030,1031,1032,1033,1034,1035,1036,1037,1038,1039,1040,1041,1042,1043,1044,1045,1046,1047,1048,1049,1050,1051,1052,1053,1054,1055,1056,1057,1058,1059,1060,1061,1062,1063,1064,1065,1066,1067,1068,1069,1070,1071,1072,1073,1074,1075,1076,1077,1078,1079,1080,1081,1082,1083,1084,1085,1086,1087,1088,1089,1090,1091,1092,1093,1094,1095,1096,1097,1098,1099,1100,1102,1104,1105,1106,1107,1108,1110,1111,1112,1113,1114,1117,1119,1121,1122,1123,1124,1126,1130,1131,1132,1137,1138,1141,1145,1147,1148,1149,1151,1152,1154,1163,1164,1165,1166,1169,1174,1175,1183,1185,1186,1187,1192,1198,1199,1201,1213,1216,1217,1218,1233,1234,1236,1244,1247,1248,1259,1271,1272,1277,1287,1296,1300,1301,1309,1310,1311,1322,1328,1334,1352,1417,1433,1434,1443,1455,1461,1494,1500,1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687,1688,1700,1717,1718,1719,1720,1721,1723,1755,1761,1782,1783,1801,1805,1812,1839,1840,1862,1863,1864,1875,1900,1914,1935,1947,1971,1972,1974,1984,1998,1999,2000,2001,2002,2003,2004,2005,2006,2007,2008,2009,2010,2013,2020,2021,2022,2030,2033,2034,2035,2038,2040,2041,2042,2043,2045,2046,2047,2048,2049,2065,2068,2099,2100,2103,2105,2106,2107,2111,2119,2121,2126,2135,2144,2160,2161,2170,2179,2190,2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381,2382,2383,2393,2394,2399,2401,2492,2500,2522,2525,2557,2601,2602,2604,2605,2607,2608,2638,2701,2702,2710,2717,2718,2725,2800,2809,2811,2869,2875,2909,2910,2920,2967,2968,2998,3000,3001,3003,3005,3006,3007,3011,3013,3017,3030,3031,3052,3071,3077,3128,3168,3211,3221,3260,3261,3268,3269,3283,3300,3301,3306,3322,3323,3324,3325,3333,3351,3367,3369,3370,3371,3372,3389,3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689,3690,3703,3737,3766,3784,3800,3801,3809,3814,3826,3827,3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000,4001,4002,4003,4004,4005,4006,4045,4111,4125,4126,4129,4224,4242,4279,4321,4343,4443,4444,4445,4446,4449,4550,4567,4662,4848,4899,4900,4998,5000,5001,5002,5003,5004,5009,5030,5033,5050,5051,5054,5060,5061,5080,5087,5100,5101,5102,5120,5190,5200,5214,5221,5222,5225,5226,5269,5280,5298,5357,5405,5414,5431,5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678,5679,5718,5730,5800,5801,5802,5810,5811,5815,5822,5825,5850,5859,5862,5877,5900,5901,5902,5903,5904,5906,5907,5910,5911,5915,5922,5925,5950,5952,5959,5960,5961,5962,5963,5987,5988,5989,5998,5999,6000,6001,6002,6003,6004,6005,6006,6007,6009,6025,6059,6100,6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565,6566,6567,6580,6646,6666,6667,6668,6669,6689,6692,6699,6779,6788,6789,6792,6839,6881,6901,6969,7000,7001,7002,7004,7007,7019,7025,7070,7100,7103,7106,7200,7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777,7778,7800,7911,7920,7921,7937,7938,7999,8000,8001,8002,8007,8008,8009,8010,8011,8021,8022,8031,8042,8045,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089,8090,8093,8099,8100,8180,8181,8192,8193,8194,8200,8222,8254,8290,8291,8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651,8652,8654,8701,8800,8873,8888,8899,8994,9000,9001,9002,9003,9009,9010,9011,9040,9050,9071,9080,9081,9090,9091,9099,9100,9101,9102,9103,9110,9111,9200,9207,9220,9290,9415,9418,9485,9500,9502,9503,9535,9575,9593,9594,9595,9618,9666,9876,9877,9878,9898,9900,9917,9929,9943,9944,9968,9998,9999,10000,10001,10002,10003,10004,10009,10010,10012,10024,10025,10082,10180,10215,10243,10566,10616,10617,10621,10626,10628,10629,10778,11110,11111,11967,12000,12174,12265,12345,13456,13722,13782,13783,14000,14238,14441,14442,15000,15002,15003,15004,15660,15742,16000,16001,16012,16016,16018,16080,16113,16992,16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221,20222,20828,21571,22939,23502,24444,24800,25734,25735,26214,27000,27352,27353,27355,27356,27715,28201,30000,30718,30951,31038,31337,32768,32769,32770,32771,32772,32773,32774,32775,32776,32777,32778,32779,32780,32781,32782,32783,32784,32785,33354,33899,34571,34572,34573,35500,38292,40193,40911,41511,42510,44176,44442,44443,44501,45100,48080,49152,49153,49154,49155,49156,49157,49158,49159,49160,49161,49163,49165,49167,49175,49176,49400,49999,50000,50001,50002,50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055,55056,55555,55600,56737,56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389]
        
        try:
            ports = []
            ranges = port_range.split(',')
            for r in ranges:
                if '-' in r:
                    start, end = map(int, r.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(r))
            return sorted(list(set(ports)))
        except:
            return []
