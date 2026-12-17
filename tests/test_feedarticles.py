"""The indicators taken from the article behind a feed post (#437)."""

import ast
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import feedarticles  # noqa: E402

LISTS = feedarticles.Warninglists()
PAGE = 'blog.talosintelligence.com'


def found(text, page_host=PAGE, lists=LISTS):
    return feedarticles.indicators(text, page_host, lists)


class TextTests(unittest.TestCase):
    def test_the_article_without_scripts_menus_and_footers(self):
        page = ('<html><head><title>t</title><script>var ip="185.196.9[.]74"</script></head><body>'
                '<nav>evil[.]menu</nav><article><h1>Report</h1><p>C2: 185.196.9[.]75</p>'
                '<table><tr><td>a.b[.]com</td><td>d41d8cd98f00b204e9800998ecf8427f</td></tr></table>'
                '<p>x &amp; y</p></article><footer>evil[.]footer</footer></body></html>')
        text = feedarticles.article_text(page)
        self.assertIn('185.196.9[.]75', text)
        self.assertIn('x & y', text)
        for gone in ('185.196.9[.]74', 'evil[.]menu', 'evil[.]footer', 'var ip'):
            self.assertNotIn(gone, text)
        # Table cells and paragraphs do not run together.
        self.assertIn('a.b[.]com\n', text)

    def test_broken_html_still_gives_text(self):
        self.assertIn('1.2.3[.]4', feedarticles.article_text('<p>1.2.3[.]4<div><nav>x'))


class RuleTests(unittest.TestCase):
    def test_a_hash_always(self):
        self.assertEqual(found('sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'),
                         {'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef': 'sha256'})

    def test_cves_and_techniques_as_written(self):
        self.assertEqual(found('CVE-2026-1234 and T1059.001'), {'CVE-2026-1234': 'cve', 'T1059.001': 'technique'})

    def test_addresses_domains_and_urls_only_when_defanged(self):
        self.assertEqual(found('185.196.9[.]74 evil[.]example[.]net hxxps://evil[.]example[.]net/a.php'), {
            '185.196.9.74': 'ip', 'evil.example.net': 'domain', 'https://evil.example.net/a.php': 'url'})
        self.assertEqual(found('185.196.9.74 evil.example.net https://evil.example.net/a.php 7.2.9.0 '
                               'subprocess.run vb.net'), {})

    def test_an_ipv6_address_and_a_url_host_in_one_form(self):
        # As feedsearch puts a query (feedstore.canonical), so that it finds them however they were written.
        self.assertEqual(found('2001[:]DB8::1 hxxps://EVIL[.]example[.]net/A.php', lists=None),
                         {'2001:db8::1': 'ipv6', 'https://evil.example.net/A.php': 'url'})
        # Refanged, HXXPS is httpS.
        self.assertEqual(found('HXXPS://evil[.]example[.]net/B.php', lists=None),
                         {'https://evil.example.net/B.php': 'url'})

    def test_a_defanged_file_name_is_no_domain(self):
        self.assertEqual(found('svchost[.]exe install-1[.]bat payload[.]zip'), {})

    def test_never_the_articles_own_site(self):
        self.assertEqual(found('blog.talosintelligence[.]com talosintelligence[.]com '
                               'x.blog.talosintelligence[.]com hxxps://blog.talosintelligence[.]com/a'), {})
        self.assertEqual(found('hxxps://blog.talosintelligence[.]com/a', page_host=''),
                         {'https://blog.talosintelligence.com/a': 'url'})

    def test_warninglists(self):
        for text in ('google[.]com', 'www[.]microsoft[.]com', '10.0.0[.]5', '192.0.2[.]1', '2001:db8::1[:]',
                     'd41d8cd98f00b204e9800998ecf8427e', '44d88612fea8a8f36de82e1278abb02f'):
            with self.subTest(text=text):
                self.assertEqual(found(text), {})

    def test_a_listed_domain_is_matched_exactly(self):
        # Measured: subdomains on workers.dev, trycloudflare.com and nip.io are attacker infrastructure.
        self.assertEqual(found('workers[.]dev abc[.]workers[.]dev hxxps://raw[.]githubusercontent[.]com/x/y.ps1'), {
            'abc.workers.dev': 'domain', 'https://raw.githubusercontent.com/x/y.ps1': 'url'})

    def test_a_bare_url_of_a_listed_name_is_no_indicator(self):
        self.assertEqual(found('hxxps://www[.]bing[.]com/ hxxp://10.0.0[.]5/x.exe'), {})

    def test_without_lists_nothing_is_listed(self):
        self.assertEqual(found('google[.]com', lists=None), {'google.com': 'domain'})


class WarninglistTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write(self, name, kind, values):
        (self.dir / f'{name}.json').write_text(json.dumps({'type': kind, 'list': values}))

    def test_none_is_an_error(self):
        with self.assertRaises(ValueError):
            feedarticles.Warninglists(self.dir)
        self.write('odd', 'regex', ['.*'])
        with self.assertRaises(ValueError):
            feedarticles.Warninglists(self.dir)

    def test_types(self):
        self.write('nets', 'cidr', ['10.0.0.0/8', '2001:db8::/32', 'not a network'])
        self.write('names', 'hostname', ['.Example.COM', 'www.other.example'])
        self.write('hashes', 'string', ['D41D8CD98F00B204E9800998ECF8427E'])
        lists = feedarticles.Warninglists(self.dir)
        self.assertEqual(sorted(lists.loaded), ['hashes', 'names', 'nets'])
        self.assertTrue(lists.listed('10.1.2.3', 'ip'))
        self.assertTrue(lists.listed('2001:db8::5', 'ipv6'))
        self.assertFalse(lists.listed('11.1.2.3', 'ip'))
        self.assertTrue(lists.listed('www.example.com', 'domain'))
        self.assertTrue(lists.listed('other.example', 'domain'))
        self.assertFalse(lists.listed('sub.example.com', 'domain'))
        self.assertTrue(lists.listed('d41d8cd98f00b204e9800998ecf8427e', 'md5'))
        # A URL: by the address range it points at, or when it is no more than a listed name.
        self.assertTrue(lists.listed('http://10.0.0.5/share/x.exe', 'url'))
        self.assertTrue(lists.listed('https://www.example.com/', 'url'))
        self.assertTrue(lists.listed('https://example.com', 'url'))
        self.assertFalse(lists.listed('https://example.com/x.ps1', 'url'))
        self.assertFalse(lists.listed('https://example.com/?id=1', 'url'))
        self.assertFalse(lists.listed('https://sub.example.com/', 'url'))
        self.assertFalse(lists.listed('http://11.0.0.5/', 'url'))

    def test_the_bundled_lists_are_the_ones_update_py_names(self):
        tree = ast.parse((ROOT / 'warninglists' / 'update.py').read_text())
        named = next(ast.literal_eval(node.value) for node in tree.body
                     if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == 'LISTS')
        self.assertEqual(sorted(LISTS.loaded), sorted(named))
        self.assertTrue((ROOT / 'warninglists' / 'SOURCE').read_text().startswith(
            'https://github.com/MISP/misp-warninglists/tree/'))

    def test_the_lists_reach_git_and_the_image(self):
        # Both ignore *.json; without the exception the container reads no article.
        for ignore in ('.gitignore', '.dockerignore'):
            with self.subTest(ignore=ignore):
                lines = [line.strip() for line in (ROOT / ignore).read_text().splitlines()]
                self.assertGreater(lines.index('!warninglists/*.json'), lines.index('*.json'))


class FakeResponse:
    def __init__(self, status=200, body=b'<p>hi</p>', kind='text/html; charset=utf-8', location=None, encoding='utf-8'):
        self.status_code, self.body, self.encoding = status, body, encoding
        self.headers = {'Content-Type': kind}
        if location:
            self.headers['Location'] = location
        self.closed = False

    def iter_content(self, size):
        size = getattr(self, 'chunk', size)
        self.chunks_read = 0
        for start in range(0, len(self.body), size):
            self.chunks_read += 1
            yield self.body[start:start + size]

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, *responses):
        self.responses, self.asked = list(responses), []

    def get(self, url, **kwargs):
        self.asked.append(url)
        self.kwargs = kwargs
        answer = self.responses.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def resolver(table):
    def resolve(host, port, proto=None):
        if host not in table:
            raise socket.gaierror('unknown')
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, '', (table[host], port))]
    return resolve


PUBLIC = resolver({'blog.example': '93.184.216.34', 'cdn.example': '93.184.216.35', 'inside.example': '10.0.0.5',
                   'meta.example': '169.254.169.254'})


class FetchTests(unittest.TestCase):
    def fetch(self, url, *responses):
        session = FakeSession(*responses)
        return feedarticles.fetch(url, session, PUBLIC), session

    def refused(self, url, *responses, retry):
        session = FakeSession(*responses)
        with self.assertRaises(feedarticles.FetchError) as raised:
            feedarticles.fetch(url, session, PUBLIC)
        self.assertIs(raised.exception.retry, retry)
        return str(raised.exception), session

    def test_a_page(self):
        page, session = self.fetch('https://blog.example/a', FakeResponse(body='<p>é</p>'.encode()))
        self.assertEqual(page, '<p>é</p>')
        self.assertEqual(session.kwargs['headers']['User-Agent'], feedarticles.AGENT)
        self.assertIs(session.kwargs['allow_redirects'], False)

    def test_never_into_the_network_it_runs_in(self):
        for url in ('https://inside.example/a', 'http://meta.example/latest/meta-data/',
                    'http://127.0.0.1/', 'http://[::1]/'):
            with self.subTest(url=url):
                reason, session = self.refused(url, retry=False)
                self.assertEqual(session.asked, [])
                self.assertIn('not a public one', reason)

    def test_only_http_on_web_ports(self):
        for url in ('ftp://blog.example/a', 'file:///etc/passwd', 'https://blog.example:8443/a', 'https://[bad'):
            with self.subTest(url=url):
                _reason, session = self.refused(url, retry=False)
                self.assertEqual(session.asked, [])

    def test_a_redirect_is_checked_like_the_link(self):
        page, session = self.fetch('https://blog.example/a', FakeResponse(301, location='https://cdn.example/b'),
                                   FakeResponse())
        self.assertEqual(session.asked, ['https://blog.example/a', 'https://cdn.example/b'])
        _reason, session = self.refused('https://blog.example/a', FakeResponse(302, location='http://inside.example/'),
                                        retry=False)
        self.assertEqual(session.asked, ['https://blog.example/a'])

    def test_too_many_redirects(self):
        hops = [FakeResponse(302, location='/again')] * (feedarticles.MAX_REDIRECTS + 1)
        self.assertIn('too many redirects', self.refused('https://blog.example/a', *hops, retry=False)[0])

    def test_what_is_tried_again(self):
        self.refused('https://blog.example/a', FakeResponse(503), retry=True)
        self.refused('https://blog.example/a', ConnectionError('reset'), retry=True)
        self.refused('https://nowhere.example/a', retry=True)
        self.refused('https://blog.example/a', FakeResponse(404), retry=False)
        self.assertIn('not a web page (application/pdf)',
                      self.refused('https://blog.example/a', FakeResponse(kind='application/pdf'), retry=False)[0])

    def test_a_page_that_breaks_off_is_tried_again(self):
        response = FakeResponse()
        response.iter_content = lambda size: iter(mock.Mock(side_effect=ConnectionError('reset'))())
        self.assertEqual(self.refused('https://blog.example/a', response, retry=True)[0], 'ConnectionError')
        self.assertTrue(response.closed)

    def test_a_large_page_is_read_so_far(self):
        response = FakeResponse(body=b'x' * 1000)
        response.chunk = 10
        with mock.patch.object(feedarticles, 'MAX_BYTES', 100):
            page, _session = self.fetch('https://blog.example/a', response)
        self.assertEqual(len(page), 100)
        self.assertEqual(response.chunks_read, 10)    # and no further

    def test_a_slow_page_is_given_up_on(self):
        with mock.patch.object(feedarticles, 'READ_SECONDS', -1):
            self.assertIn('not read within', self.refused('https://blog.example/a', FakeResponse(), retry=True)[0])

    def test_an_unknown_charset(self):
        page, _session = self.fetch('https://blog.example/a', FakeResponse(body=b'<p>a</p>', encoding='x-nonsense'))
        self.assertEqual(page, '<p>a</p>')

    def test_page_host(self):
        self.assertEqual(feedarticles.page_host('https://Blog.Example:443/a'), 'blog.example')
        self.assertEqual(feedarticles.page_host(None), '')


if __name__ == '__main__':
    unittest.main()
