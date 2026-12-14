from subsurfer.core.controller.controller import SubSurferController


def test_port_scan_results_display_each_port_once(capsys, tmp_path):
    controller = SubSurferController("example.com", silent=True)
    results = {
        'subdomains': set(),
        'web_servers': set(),
        'web_services': {},
        'enabled_services': set(),
        'all_urls': {
            'example.com': [
                ('https://example.com:80', 80),
                ('https://example.com', 443),
            ],
        },
    }
    expected_urls = ['https://example.com:80', 'https://example.com:443']

    controller.print_results(results)
    terminal_lines = capsys.readouterr().out.splitlines()
    assert [line for line in terminal_lines if line.startswith('https://')] == expected_urls

    controller.print_results(results, output_mode="web")
    assert capsys.readouterr().out.splitlines() == sorted(expected_urls)

    output_path = tmp_path / "results.txt"
    controller.save_results(results, str(output_path))
    saved_lines = output_path.read_text(encoding="utf-8").splitlines()
    assert [line for line in saved_lines if line.startswith('https://')] == expected_urls
