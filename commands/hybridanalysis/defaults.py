#!/usr/bin/env python3

BINDS = ['@hybridanalysis', '@ha']
CHANS = ['debug']
APIURL = {
    'hybridanalysis':   {'url': 'https://hybrid-analysis.com/api/v2/',
                         'key': '<your-api-key>',
                         'secret': '<your-api-secret>'},
}
CONTENTTYPE = 'application/json'
HELP = {
    'DEFAULT': {
        'args': '<IPv4|IPv6|domain|hostname|md5|sha1|sha256|sha512|url|ssdeep|malware family>',
        'desc': 'Query the Hybrid-Analysis API for various types of information. A hash shows the sample as a card: '
                'its verdict, red for malicious and amber for suspicious, threat score, AV detection, family and names; '
                'its sandbox reports; the network, ATT&CK techniques, signatures and extracted files of the first report '
                'that succeeded; and samples similar to it or in its context. Every answer is attached as JSON. A hash '
                'no sample has is searched as an import hash (MD5) or an Authenticode hash (SHA256). Any other value is '
                'a search, shown as a table of the samples found.',
    },
}
