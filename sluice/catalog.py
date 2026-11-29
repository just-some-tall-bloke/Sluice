"""Disabled service starters based on their official public entry domains.

These are discovery aids, not complete authentication/CDN inventories.
Existing observed profiles are never overwritten by seeding.
"""

STARTERS = [
    ('ITVX', 'GB', 'itv.com', 'https://www.itv.com/'),
    ('Channel 4', 'GB', 'channel4.com', 'https://www.channel4.com/'),
    ('5 / My5', 'GB', 'channel5.com', 'https://www.channel5.com/'),
    ('U / UKTV Play', 'GB', 'u.co.uk', 'https://u.co.uk/'),
    ('RCTI+', 'ID', 'rctiplus.com', 'https://www.rctiplus.com/'),
    ('Hulu', 'US', 'hulu.com', 'https://www.hulu.com/'),
    ('Peacock', 'US', 'peacocktv.com', 'https://www.peacocktv.com/'),
    ('Paramount+', '', 'paramountplus.com', 'https://www.paramountplus.com/'),
    ('Disney+', '', 'disneyplus.com', 'https://www.disneyplus.com/'),
    ('Netflix', '', 'netflix.com', 'https://www.netflix.com/'),
]


def starters(existing_names=()):
    profiles = []
    for name, country, suffix, source in STARTERS:
        if name in existing_names:
            continue
        notes = ('Disabled discovery starter: official entry domain only, checked 2026-11-28. '
                 'Learn authentication, API and exact media/CDN hosts on the selected device before enabling. '
                 'Assign the intended country and a verified matching tunnel. Source: ' + source)
        if name == 'Hulu':
            notes += ' The public landing currently redirects to Disney+; shared infrastructure needs careful review.'
        profiles.append({'name': name, 'country': country, 'description': 'Provisional discovery starter',
                         'domains': [suffix], 'cidrs': [], 'clients': [], 'action': 'vpn',
                         'enabled': False, 'tunnel_id': None, 'priority': 100, 'dns_policy': 'tunnel',
                         'fail_open': False, 'validation_status': 'provisional', 'notes': notes})
    return profiles
