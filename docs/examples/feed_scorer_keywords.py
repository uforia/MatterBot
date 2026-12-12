#!/usr/bin/env python3
"""Example relevance scorer for matterfeed: a keyword allow list and deny list.

Copy it somewhere of your own, edit the two lists, and point the config at it
(see docs/FEEDS.md, "Relevance scorer"):

    Modules:
      scorer:
        file: "/etc/matterbot/scorer.py"
        threshold: 0.5

With that threshold a post with a deny word is dropped and every other post is
posted. Raise the threshold above 0.5 to post only what has an allow word.
"""

# Lower case. A post that contains one of these is always posted.
ALLOW = ('fortinet', 'citrix', 'ivanti', 'actively exploited')
# Lower case. A post that contains one of these, and no allow word, is dropped.
DENY = ('webinar', 'sponsored', 'podcast')


def score(module_name, channel, content):
    """(score, reason) for one feed post. Called once per new post, before it is posted."""
    text = content.lower()
    for word in ALLOW:
        if word in text:
            return 1.0, f'allow word "{word}"'
    for word in DENY:
        if word in text:
            return 0.0, f'deny word "{word}"'
    return 0.5, 'no keyword matched'
