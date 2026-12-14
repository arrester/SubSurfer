import pytest

from subsurfer.core.handler.passive.cloud_endpoints import CloudEndpointDetector


@pytest.mark.parametrize('reference, provider, service, endpoint', [
    ('https://assets.s3.us-east-1.amazonaws.com/photo.jpg', 'AWS', 'Amazon S3',
     'assets.s3.us-east-1.amazonaws.com'),
    ('https://s3-us-west-2.amazonaws.com/assets/photo.jpg?X-Amz-Signature=secret', 'AWS', 'Amazon S3',
     's3-us-west-2.amazonaws.com/assets'),
    ('https://s3.dualstack.cn-north-1.amazonaws.com.cn/assets', 'AWS', 'Amazon S3',
     's3.dualstack.cn-north-1.amazonaws.com.cn/assets'),
    ('http://assets.s3-website.eu-west-2.amazonaws.com/', 'AWS', 'Amazon S3',
     'assets.s3-website.eu-west-2.amazonaws.com'),
    ('https://contoso.blob.core.windows.net/container/path?sig=secret', 'Azure', 'Azure Blob Storage',
     'contoso.blob.core.windows.net'),
    ('https://contoso.z14.blob.storage.azure.net/container', 'Azure', 'Azure Blob Storage',
     'contoso.z14.blob.storage.azure.net'),
    ('https://contoso.z13.web.core.windows.net/', 'Azure', 'Azure Storage Static Website',
     'contoso.z13.web.core.windows.net'),
    ('https://assets.storage.googleapis.com/photo.jpg', 'Google Cloud', 'Google Cloud Storage',
     'assets.storage.googleapis.com'),
    ('https://storage.googleapis.com/example.assets/photo.jpg', 'Google Cloud', 'Google Cloud Storage',
     'storage.googleapis.com/example.assets'),
    ('https://storage.googleapis.com/download/storage/v1/b/example_assets/o/photo.jpg?alt=media',
     'Google Cloud', 'Google Cloud Storage', 'storage.googleapis.com/example_assets'),
    ('https://storage.googleapis.com/storage/v1/b', 'Google Cloud', 'Google Cloud Storage',
     'storage.googleapis.com'),
    ('https://storage.cloud.google.com/assets/photo.jpg', 'Google Cloud', 'Google Cloud Storage',
     'storage.cloud.google.com/assets'),
    ('https://distribution.cloudfront.net/image.png', 'AWS', 'Amazon CloudFront', 'distribution.cloudfront.net'),
    ('https://contoso.eastus-01.azurewebsites.net/', 'Azure', 'Azure App Service',
     'contoso.eastus-01.azurewebsites.net'),
    ('https://catalog-123456.us-central1.run.app/', 'Google Cloud', 'Cloud Run',
     'catalog-123456.us-central1.run.app'),
])
def test_recognizes_cloud_endpoint_formats(reference, provider, service, endpoint):
    detector = CloudEndpointDetector()
    detector.observe_response(reference, {})

    assert detector.get_results() == [
        {'provider': provider, 'service': service, 'endpoint': endpoint, 'sources': ['response-url']}
    ]


def test_combines_evidence_and_resolves_page_and_header_links():
    detector = CloudEndpointDetector()
    detector.observe_dns({'ASSETS.S3.AMAZONAWS.COM.', 'example.com'})
    detector.observe_response(
        'https://www.example.com/',
        {
            'lOcAtIoN': '//assets.s3.amazonaws.com/image.png',
            'Link': '<//contoso.blob.core.windows.net/container>; rel="preload", '
                    '<https://storage.googleapis.com/maps/a,b.jpg>; rel="preload"'
        },
        '<base href="https://assets.s3.amazonaws.com/">'
        '<img src="logo.png">'
        '<script src="https://assets.S3.AMAZONAWS.COM/other.js?token=secret"></script>'
        '<a href="https://storage.googleapis.com/maps/other.jpg">Maps</a>'
    )

    assert detector.get_results() == [
        {'provider': 'AWS', 'service': 'Amazon S3', 'endpoint': 'assets.s3.amazonaws.com',
         'sources': ['dns', 'page-link', 'response-header']},
        {'provider': 'Azure', 'service': 'Azure Blob Storage', 'endpoint': 'contoso.blob.core.windows.net',
         'sources': ['response-header']},
        {'provider': 'Google Cloud', 'service': 'Google Cloud Storage', 'endpoint': 'storage.googleapis.com/maps',
         'sources': ['page-link', 'response-header']}
    ]


def test_ignores_other_hosts_and_malformed_links():
    detector = CloudEndpointDetector()
    detector.observe_dns({'s3.amazonaws.com.example.com', 'unrelated.amazonaws.com', 'blob.core.windows.net'})
    detector.observe_response(
        'https://www.example.com/',
        {'Location': 'https://assets.s3.amazonaws.com@www.example.com/', 'Content-Location': 'https://[invalid'},
        '<a href="ftp://assets.storage.googleapis.com/">FTP</a>'
        '<a href="/assets.storage.googleapis.com/">Relative lookalike</a>'
        '<a href="https://www.example.com/?url=https://assets.s3.amazonaws.com/">Query parameter</a>'
        '<a href="https://www.example.com\\@assets.s3.amazonaws.com/">Malformed URL</a>'
        '<a href="https://assets.storage.googleapis.com.example.com/">Suffix lookalike</a>'
    )

    assert detector.get_results() == []
