#!/usr/bin/env python3

import io
import pandas as pd
import requests
from datetime import datetime

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

log = logging.getLogger('MatterBot')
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

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _code(value):
    """A value from the API in a code span; nothing for an empty one, as `` is no code span."""
    text = _cell(value).strip()
    return f"`{text}`" if text else ''


def process(command, channel, username, params, files, conn,):
    if not params:
        return {'messages': [{'text': "No parameters provided."}]}
    # The placeholder from defaults.py is not a key: say so and send nothing.
    key = settings.APIURL['grayhat'].get('key')
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'GrayHatWarfare is not configured. Set `key` in `settings.py` (https://grayhatwarfare.com/).'}]}

    param = params[0:]

    try:
        messages = []
        api_url = f"{settings.APIURL['grayhat']['url']}files?keywords={' '.join(param)}"

        # Request headers
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'Authorization': f"Bearer {settings.APIURL['grayhat']['key']}",
            'User-Agent': 'MatterBot integration for grayhat v1.0',
        }

        # Request data from the API
        response = requests.get(api_url, headers=headers, timeout=(10, 30))
        # Ensure we raise an error for bad status codes
        response.raise_for_status()
        # Assign response to variable
        json_response = response.json()

        def output_to_csv(data): # Generate csv for detailed results
            uploads = []
            fname = f'grayhat_{datetime.now().strftime("%m%d%Y_%H%M%S")}.csv'
            df = pd.DataFrame(data)
            df_sorted = df.sort_values(by='lastModified')
            output = io.StringIO()
            df_sorted.to_csv(output, index=False)
            csv_bytes = output.getvalue().encode('utf-8')
            upload = {
                'filename': fname,
                'bytes': csv_bytes
            }
            uploads.append(upload)
            return uploads
        
        def convert_to_gmt(timestamp):
            if isinstance(timestamp, int) or (isinstance(timestamp, str) and timestamp.isdigit()):
                dt = datetime.fromtimestamp(int(timestamp))
                return dt.strftime('%Y-%m-%d %H:%M:%S GMT') # Convert posix timestamp to human readable
            return ''

        def collect_file_data(data):
            records = []
            buckets = set()
            for item in data:
                if isinstance(item, dict):
                    record = {
                        'bucket': item.get('bucket'),
                        'fullPath': item.get('fullPath'),
                        'type': item.get('type'),
                        'size': item.get('size'),
                        'lastModified': convert_to_gmt(item.get('lastModified'))
                    }
                    if record['bucket'] not in buckets:
                        records.append(record)
                        buckets.add(record['bucket'])
            return records

        def generate_markdown_table(data):             
            if not data:
                return "No records found.\n"
            
            table = f"**Showing {len(records)} bucket(s).**\n"
            table += "*It is possible that there is more than 1 file in a bucket, check csv for details.*\n\n"

            headers = ['Bucket', 'Filename', 'Type', 'Size (b)', 'Last Modified (UTC)']
            table += "| " + " | ".join(headers) + " |\n"
            table += "| " + " | ".join([":-"] * len(headers)) + " |\n"

            keys = ['bucket', 'fullPath', 'type', 'size', 'lastModified']
            data_sorted = sorted(data, key=lambda row: row.get('lastModified', ''), reverse=True)
            # Every bucket once. This was `while len(table) < 10000`, around the
            # loop over all rows: a short list was written out again and again
            # until the text was long enough.
            shown = 0
            for row in data_sorted:
                values = [_code(row.get(key, '')) for key in keys]
                line = "| " + " | ".join(values) + " |\n"
                if len(table) + len(line) > 10000:
                    break
                table += line
                shown += 1
            if shown < len(data_sorted):
                table += f"\n*{len(data_sorted) - shown} more bucket(s) are in the csv.*\n"
            return table
        
        records = collect_file_data(json_response['files'])
        if records:
            table_msg = generate_markdown_table(records)

            messages.append({'text': table_msg.strip()})
            messages.append({
                'text': 'Grayhatwarfare CSV output', 
                'uploads': output_to_csv(json_response['files'])
                    })
        else:
            messages.append({'text': "No public records found."})

    except requests.exceptions.RequestException:
        if response.status_code == 400:
            messages.append({'text': f"Input `{param}` is invalid."})
        elif response.status_code == 429:
            messages.append({'text': "Rate limit exceeded."})
        else:    
            # Handle HTTP request errors
            log.exception("grayhat module error")
            messages.append({'text': 'The Grayhat Warfare lookup failed; see the bot log for details.'})
    except Exception:
        # Catch other unexpected errors
        log.exception("grayhat module error")
        messages.append({'text': 'The Grayhat Warfare lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
