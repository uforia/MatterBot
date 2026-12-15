#!/usr/bin/env python3

import logging
import ast
import datetime
import json
import os
import pypandoc
import re
import requests
import weasyprint

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
_pkg = __package__ or Path(__file__).parent.name
def _load(module_name):
    try:
        return import_module(f".{module_name}", package=_pkg)
    except ModuleNotFoundError:
        try:
            return import_module(module_name)
        except ModuleNotFoundError:
            return None
_defaults = _load("defaults")
_settings = _load("settings")
_settings_dict = {
    k: v
    for mod in (_defaults, _settings)
    if mod
    for k, v in vars(mod).items()
    if not k.startswith("__")
}
settings = SimpleNamespace(**_settings_dict)
### Loader end, actual module functionality starts here

log = logging.getLogger('MatterBot')


def process(command, channel, username, params, files, conn):
    messages = []
    try:
        if len(params)>1:
            command = params[0].lower()
            cve = params[1].upper()
            if command not in ('create', 'pdf'):
                messages.append({'text': "Please choose to `create` a WikiJS page for a CVE, or to generate a `pdf` for a CVE!"})
            elif not re.match(r'^CVE-\d{4}-\d{4,7}$', cve):
                messages.append({'text': "Please specify the CVE number, e.g.: `CVE-2023-20855`!"})
            else:
                cvssMetrics = ['cvssMetricV31', 'cvssMetric30', 'cvssMetric21']
                headers = {
                    'Authorization': 'Bearer %s' % settings.APIURL['ewa']['token'],
                    'Content-Type': settings.CONTENTTYPE,
                }
                if command == 'pdf':
                    ### Create a PDF from the page
                    contentid = None
                    query = """
                        {
                            pages {
                                list (orderBy: TITLE) {
                                    id,
                                    title
                                }
                            }
                        }
                    """
                    query = json.dumps({'query': query.strip()})
                    with requests.post(settings.APIURL['ewa']['url']+'/graphql', headers=headers, data=query, timeout=(10, 30)) as response:
                        json_response = response.json()
                        if 'data' in json_response:
                            if 'pages' in json_response['data']:
                                if 'list' in json_response['data']['pages']:
                                    for result in json_response['data']['pages']['list']:
                                        if result['title'] == cve:
                                            contentid = result['id']
                    if contentid:
                        query = """
                            {
                                pages {
                                    single ( id: """+str(contentid)+""" ) {
                                        content
                                    }
                                }
                            }
                        """
                        query = json.dumps({'query': query.strip()})
                        try:
                            with requests.post(settings.APIURL['ewa']['url']+'/graphql', headers=headers, data=query, timeout=(10, 30)) as response:
                                json_response = response.json()
                                content = json_response['data']['pages']['single']['content']
                                MODULEDIR = "commands/ewa/"
                                mdfile = MODULEDIR+cve+'.md'
                                htmlfile = MODULEDIR+cve+'.html'
                                cssfile = MODULEDIR+settings.HTMLCSS
                                pdffile = MODULEDIR+cve+'.pdf'
                                format = 'markdown'
                                extra_args = ['--section-divs', '--number-offset=0']
                                with open(MODULEDIR+settings.HTMLHEADER) as f:
                                    header = f.read()
                                    header = header.replace('%title%', settings.EWAHEADER)
                                    header = header.replace('%subtitle%', cve)
                                    header = header.replace('%date%', datetime.datetime.now().strftime('%A, %d %B %Y'))
                                with open(MODULEDIR+settings.HTMLFOOTER) as f:
                                    footer = f.read()
                                html = header + pypandoc.convert_text(content, 'html', format=format, extra_args=extra_args) + footer
                                html = html.replace('<!-- Titlebreak -->',settings.HTMLTITLEBREAK)
                                html = html.replace('<!-- Pagebreak -->',settings.HTMLPAGEBREAK)
                                html = html.replace('<!-- TOC -->',settings.HTMLTOC)
                                html = html.replace('</section>','')
                                if settings.HTMLTOC in html:
                                    toc = ''
                                    sections = re.findall(r'<section id=[^>]+>',html,re.DOTALL)
                                    for section in sections:
                                        html = re.sub('</h1>(?!</section>)','</h1></section>',html,flags=re.DOTALL)
                                        html = re.sub('</h2>(?!</section>)','</h2></section>',html,flags=re.DOTALL)
                                        html = re.sub('</h3>(?!</section>)','</h3></section>',html,flags=re.DOTALL)
                                        html = re.sub('</h4>(?!</section>)','</h4></section>',html,flags=re.DOTALL)
                                        html = re.sub('</h5>(?!</section>)','</h5></section>',html,flags=re.DOTALL)
                                        html = re.sub('</h6>(?!</section>)','</h6></section>',html,flags=re.DOTALL)
                                        m = re.search('id=\"(.+?)\"', section)
                                        if m:
                                            chaptertitle = m.group(1)
                                            '''
                                            toc += '\n<li><a href="#'+chaptertitle+'" class="toctext"></a> <a href="'+chaptertitle+'" class="tocpagenr"> </a></li>'
                                            '''
                                            toc += '<div class="entry">'
                                            toc += '<div class="left"><a href="#'+chaptertitle+'" class="toctext"></a></div>'
                                            toc += '<div class="right"><a href="#'+chaptertitle+'" class="tocpagenr"></a></div>'
                                            toc += '</div><br />'
                                            toc += '\n'
                                    html = html.replace('%TOC%',toc)
                                with open(mdfile, 'wb') as f:
                                    f.write(content.encode())
                                    f.flush()
                                with open(htmlfile, 'wb') as f:
                                    f.write(html.encode())
                                    f.flush()
                                html_writer = weasyprint.HTML(htmlfile)
                                css = weasyprint.CSS(filename=MODULEDIR+settings.HTMLCSS, base_url=MODULEDIR+settings.HTMLTEMPLATEDIR)
                                html_writer.write_pdf(pdffile, stylesheets=[cssfile])
                                try:
                                    with open(pdffile, 'rb') as f:
                                        bytes = f.read()
                                    if len(bytes):
                                        messages.append({
                                            'text': 'Early Warning / Advisory PDF generated for '+cve,
                                            'uploads': [
                                                {'filename': cve+'.pdf', 'bytes': bytes}
                                            ]
                                        })
                                    os.unlink(mdfile)
                                    os.unlink(htmlfile)
                                    os.unlink(pdffile)
                                except:
                                    raise
                        except:
                            raise
                    else:
                        messages.append({'text': "**EAW Error**: there is no CVE page yet for `%s`" % (cve,)})
                if command == 'create':
                    ### Download the CVE information
                    content = None
                    with requests.get(settings.APIURL['nvd']['url']+cve, timeout=(10, 30)) as response:
                        json_response = response.json()
                        if 'resultsPerPage' in json_response:
                            if json_response['resultsPerPage'] == 1:
                                vulnerability = json_response['vulnerabilities'][0]['cve']
                                cveid = vulnerability['id']
                                title = vulnerability['descriptions'][0]['value']
                                cvssMetrics = vulnerability['metrics']
                                vectorString = None
                                baseScore = None
                                baseSeverity = None
                                exploitability = None
                                impactScore = None
                                for metrictype in cvssMetrics:
                                    if metrictype in cvssMetrics:
                                        if 'cvssData' in cvssMetrics:
                                            cvssMetric = cvssMetrics[metrictype][0]
                                            cvssData = cvssMetric['cvssData']
                                            vectorString = cvssData['vectorString']
                                            baseScore = cvssData['baseScore']
                                            baseSeverity = cvssData['baseSeverity']
                                            exploitability = cvssMetric['exploitabilityScore']
                                            impactScore = cvssMetric['impactScore']
                                            break
                                referenceUrls = set()
                                references = vulnerability['references']
                                for reference in references:
                                    referenceUrls.add(reference['url'])
                                productnames = set()
                                if 'configurations' in vulnerability:
                                    configurations = vulnerability['configurations']
                                    for configuration in configurations:
                                        if 'nodes' in configuration:
                                            nodes = configuration['nodes']
                                            for node in nodes:
                                                for cpeMatch in node['cpeMatch']:
                                                    productnames.add(cpeMatch['criteria'].split(':')[4].replace('_',' ').title())
                                content = "\n# **%s**" % (settings.EWAHEADER,)
                                content += "\n\n"
                                content += "## **%s**: %s" % (settings.VULNTEXT, cveid)
                                content += "\n\n"
                                content += "\n|  |  |"
                                content += "\n|:-|:----|"
                                content += "\n| **%s** | %s |" % (settings.DESCTEXT, title)
                                content += "\n| **%s** | %s |" % (settings.DATETEXT, datetime.datetime.now().strftime('%A, %d %B %Y'))
                                content += "\n| **%s** | 1.0 |" % (settings.REVTEXT,)
                                if baseScore and baseSeverity:
                                    content += "\n| **CVSS Score** | %s (%s) |" % (baseScore, baseSeverity)
                                else:
                                    content += "\n| **CVSS Score** | Unknown (N/A) |"
                                if exploitability:
                                    if exploitability<=3.9:
                                        chance = settings.LOWTEXT
                                    elif exploitability>=4.0 and exploitability<=6.9:
                                        chance = settings.MEDTEXT
                                    elif exploitability>=7.0:
                                        chance = settings.HIGHTEXT
                                    content += "\n| **%s** | %s |" % (settings.CHANCETEXT, chance)
                                if impactScore:
                                    if impactScore<=3.9:
                                        schade = settings.LOWTEXT
                                    elif impactScore>=4.0 and impactScore<=6.9:
                                        schade = settings.MEDTEXT
                                    elif impactScore>=7.0:
                                        schade = settings.HIGHTEXT
                                    content += "\n| **%s** | %s |" % (settings.DMGTEXT, schade)
                                content += "\n| **CVSS String** | %s |" % (vectorString,)
                                if len(productnames):
                                    content += "\n| **%s** | %s |" % (settings.PRODTEXT, ', '.join(productnames))
                                if len(referenceUrls):
                                    content += "\n| **%s** | " % (settings.REFTEXT)
                                    for referenceUrl in referenceUrls:
                                        content += "[%s](%s), " % (referenceUrl, referenceUrl)
                                    content = content[:-2]
                                    content += " |"
                                content += "\n\n"
                                content += "\n<!-- Pagebreak -->"
                                content += "\n\n"
                                content += "\n## **%s**" % (settings.ADDDESCTEXT)
                                content += "\n\n"
                                content += "..."
                                content += "\n\n"
                                content += "\n## **%s**" % (settings.SOLTEXT)
                                content += "\n\n"
                                content += "..."
                                content += "\n\n"
                                content += "\n<!-- Pagebreak -->"
                                content += "\n\n"
                                content += "\n# %s" % (settings.FAQTEXT)
                                content += "\n"
                                content += settings.FAQCONTENT
                                content += "\n\n"
                                content += "# %s" % (settings.DISCTEXT)
                                content += "\n"
                                content += settings.DISCCONTENT
                                content += "\n"
                            if content:
                                ### Create a WikiJS page
                                description = "%s" % (title,)
                                editor = "markdown"
                                locale = "en"
                                path = "/home/%s" % (cveid,)
                                title = "%s" % (cveid,)
                                # settings.TAGS is operator-defined as a comma-
                                # quoted-strings format compatible with the legacy
                                # GraphQL-list-literal interpolation (e.g.
                                #   TAGS = '"ewa", "cve"'
                                # ). Parse it into a real Python list via
                                # ast.literal_eval wrapped in [...] for safety, then
                                # append the cveid. Operators who set TAGS = "" or
                                # who follow the documented quoted format keep
                                # working unchanged.
                                try:
                                    tags_list = list(ast.literal_eval(f"[{settings.TAGS}]"))
                                except (ValueError, SyntaxError):
                                    tags_list = []
                                tags_list = [str(t) for t in tags_list] + [cveid]
                                # GraphQL mutation — parameterized via variables so
                                # the user-controlled NVD-sourced fields (content,
                                # description, tags, title, path) cannot break out
                                # of the """-delimited string literals to inject
                                # additional mutation fields. The static mutation
                                # text below is byte-stable across invocations;
                                # only the variables dict carries user data.
                                mutation = """
                                mutation Page(
                                    $content: String!,
                                    $description: String!,
                                    $editor: String!,
                                    $isPublished: Boolean!,
                                    $isPrivate: Boolean!,
                                    $locale: String!,
                                    $path: String!,
                                    $tags: [String],
                                    $title: String!
                                ) {
                                    pages {
                                        create (
                                            content: $content,
                                            description: $description,
                                            editor: $editor,
                                            isPublished: $isPublished,
                                            isPrivate: $isPrivate,
                                            locale: $locale,
                                            path: $path,
                                            tags: $tags,
                                            title: $title
                                        )
                                        {
                                            responseResult {
                                                succeeded,
                                                errorCode,
                                                slug,
                                                message
                                            },
                                            page {
                                                id,
                                                path,
                                                title
                                            }
                                        }
                                    }
                                }
                                """
                                payload = json.dumps({
                                    'query': mutation.strip(),
                                    'variables': {
                                        'content': content,
                                        'description': description,
                                        'editor': editor,
                                        'isPublished': True,
                                        'isPrivate': False,
                                        'locale': locale,
                                        'path': path,
                                        'tags': tags_list,
                                        'title': title,
                                    },
                                })
                                with requests.post(settings.APIURL['ewa']['url']+'/graphql', headers=headers, data=payload, timeout=(10, 30)) as response:
                                    json_response = response.json()
                                    if 'data' in json_response:
                                        if 'pages' in json_response['data']:
                                            if 'create' in json_response['data']['pages']:
                                                # The page's path is NVD's id for the CVE: a link only when it is one.
                                                if re.fullmatch(r'CVE-\d{4}-\d{4,7}', str(cveid)):
                                                    messages.append({'text': "Early Warning / Advisory page generated for ["+cve+"]("+settings.APIURL['ewa']['url']+"/"+locale+path+")"})
                                                else:
                                                    messages.append({'text': "Early Warning / Advisory page generated for `%s`." % (cve,)})
                            elif json_response['resultsPerPage'] == 0:
                                messages.append({'text': "`%s` does not exist in the NVD." % (cve,)})
                        else:
                            messages.append({'text': "An error occurred querying the NVD!"})
    except Exception:
        log.exception("ewa module error")
        messages.append({'text': 'The EWA command failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
