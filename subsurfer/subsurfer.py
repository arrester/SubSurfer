#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
SubSurfer - Fast Web Bug Bounty Asset Identification Tool
"""

import asyncio
import json
import sys
import webbrowser
from contextlib import ExitStack
from threading import Thread

from subsurfer.core.cli.cli import print_banner, print_status, print_usage, console
from subsurfer.core.cli.parser import parse_args
from subsurfer.core.controller.controller import SubSurferController
from subsurfer.core.results_view.server import ResultsView
from subsurfer.core.utils.version_checker import get_version_notification


def open_results_view(url):
    """Try the default browser. The results URL is already in the terminal."""
    try:
        webbrowser.open(url)
    except (OSError, webbrowser.Error):
        pass


async def wait_for_results_view():
    """Keep completed results available until the CLI is interrupted."""
    print("Press Ctrl+C to close the results view.", flush=True)
    await asyncio.Event().wait()


async def main():
    """메인 함수"""
    # 파싱된 인자 가져오기
    args = parse_args()
    
    # 파이프라인 모드 확인
    is_pipeline = any([args.pipeweb, args.pipesub, args.pipeact, args.pipewsub, args.pipejson])
    
    # 배너 출력 (파이프라인 모드가 아닐 때)
    if not is_pipeline:
        print_banner()
    
    # 인자가 없을 때 (help 또는 --help 플래그를 포함하지 않는 경우)
    if len(sys.argv) == 1:
        print_usage()
        
        # 인자가 없을 때 타겟 도메인 필요 메시지 표시
        if not is_pipeline:
            print_status("Please specify the target domain.", "error")
            
            # 버전 알림을 맨 마지막에 표시
            version_notification = get_version_notification()
            if version_notification:
                print()
                print_status(version_notification, "warning")
        
        sys.exit(1)
    
    # 타겟 도메인이 지정되지 않았을 때 오류 메시지 출력
    if not args.target:
        if not is_pipeline:
            print_usage()
            print_status("Please specify the target domain.", "error")
            
            # 버전 알림을 맨 마지막에 표시
            version_notification = get_version_notification()
            if version_notification:
                print()
                print_status(version_notification, "warning")
                
        sys.exit(1)
        
    if not is_pipeline:
        print_status(f"Target Domain: {args.target}", "info")
    
    if args.active and not is_pipeline:
        print_status("Active scan mode is enabled.", "warning")

    opened_browser = False

    def announce_stage(label, status, url):
        nonlocal opened_browser
        print(f"{label} {status}. Results view: {url}", flush=True)
        if status == 'complete' and not opened_browser:
            opened_browser = True
            Thread(target=open_results_view, args=(url,), daemon=True).start()

    with ExitStack() as stack:
        view = None
        if not is_pipeline and not args.no_view:
            try:
                view = stack.enter_context(ResultsView(args.target, takeover=args.takeover,
                                                       on_stage_complete=announce_stage))
            except OSError as error:
                print(f"Could not start the results view ({error}). Showing terminal results.", file=sys.stderr)
            else:
                print(f"Results view: {view.url}", flush=True)

        controller = SubSurferController(
            target=args.target,
            verbose=0 if is_pipeline else args.verbose,
            active=args.active,
            silent=is_pipeline or (view is not None and not args.verbose),
        )

        ports = None
        if args.default_ports:
            ports = controller.parse_ports()
        elif args.fast_ports:
            ports = controller.get_fast_ports()
        elif args.port:
            ports = controller.parse_ports(args.port)

        results_dict, output_path = await controller.run_scan(
            ports=ports, takeover=args.takeover, output=args.output, view=view,
            web_concurrency=args.web_concurrency,
        )

        if view is None:
            print_scan_results(controller, args, is_pipeline, results_dict, output_path)
        elif output_path:
            print(f"Results saved to: {output_path}", flush=True)

        if not is_pipeline:
            version_notification = get_version_notification()
            if version_notification:
                print()
                print_status(version_notification, "warning")

        if view is not None:
            await wait_for_results_view()


def print_scan_results(controller, args, is_pipeline, results_dict, output_path):
    """Print terminal or machine-readable results when the results view is disabled."""
    if args.pipejson:
        json_results = {
            'subdomains': list(results_dict['subdomains']),
            'web_servers': list(results_dict['web_servers']),
            'enabled_services': list(results_dict['enabled_services']),
            'all_urls': {k: list(v) for k, v in results_dict['all_urls'].items()},
            'cloud_endpoints': results_dict['cloud_endpoints'],
            'vulnerable_takeover': results_dict.get('vulnerable_takeover', [])
        }
        print(json.dumps(json_results, indent=None))
        return

    output_mode = None
    if args.pipeweb:
        output_mode = "web"
    elif args.pipesub:
        output_mode = "sub"
    elif args.pipeact:
        output_mode = "act"
    elif args.pipewsub:
        output_mode = "wsub"
    controller.print_results(results_dict, output_mode, output_path)

    if args.takeover and not is_pipeline:
        print()
        print_status("Takeover Result:", "info")
        for vuln in results_dict['vulnerable_takeover']:
            console.print(f"[cyan]{vuln['domain']}[/] -> [yellow]{vuln['service']}[/] (CNAME: [magenta]{vuln['cname']}[/])")


def run_main():
    """Run the async CLI and close the results view on Ctrl+C."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    run_main()
