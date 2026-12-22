#!/usr/bin/env python3

import ast
import asyncio
import copy
import functools
import importlib
import json
import logging
import pathlib
import re
import threading
import time
import traceback
import configargparse
from mattermostdriver import Driver

import feedstore
import matterbot_admin
import matterbot_core
import matterbot_help
import matterbot_keys
import matterbot_seen
import matterbot_setup
import matterbot_structured


# Managing the MCP server's keys. Fixed, like the commands it sits next to.
MCP_COMMANDS = ('!mcp', '@mcp')

class TokenAuth():
    def __call__(self, r):
        r.headers['Authorization'] = "Bearer %s" % options.Matterbot['password']
        r.headers['X-Requested-With'] = 'XMLHttpRequest'
        return r

class MattermostManager(object):
    def __init__(self):
        # Bounded thread pool so synchronous module.process() calls don't block
        # the asyncio event loop. See call_module(). Worker count is
        # configurable via Matterbot.command_workers — set to 1 if a module
        # turns out not to be thread-safe; raise for more parallelism.
        self._runner = matterbot_core.CommandRunner(
            workers=options.Matterbot.get('command_workers', 8),
            timeout=options.Matterbot.get('command_timeout', 30),
            # Per-module call limits and the lookup cache, in a file shared with
            # the MCP server. See matterbot_core.Quota.
            quota=matterbot_core.quota_from_config(options.Modules),
        )
        # The feed posts matterfeed keeps, for the feedsearch module.
        feedstore.configure(options.Modules)
        # Which indicators people looked up, for `@seen` (matterbot_seen).
        # Marked as the bot's, so that an MCP server sharing the file records
        # its own lookups in it, and one that does not share it records none.
        self._seen = matterbot_seen.Seen.from_config(options.Modules)
        self._seen_permalink = matterbot_seen.permalink_base(options.Matterbot)
        # Setting up a channel the bot is added to (matterbot_setup). In the state
        # file, so that a restart does not lose a setup half answered.
        self._setup = matterbot_setup.SetupStore(options.Modules.get('statefile', 'matterbot-state.db') or None)
        if self._seen and self._seen.mark(permalink=self._seen_permalink):
            log.info(f"Lookups are recorded in {self._seen.path} for {self._seen.days} days "
                     f"({'with' if self._seen.names else 'without'} who looked)")
        # Maximum number of in-flight module dispatches per user. Prevents a
        # single user from saturating the bot (or the command thread-pool)
        # with parallel commands and starving other users. Further requests
        # from that user are queued behind the same asyncio.timeout window
        # as the run itself, so a spammer can self-DoS their own queue but
        # cannot block anyone else. Tunable via Matterbot.user_concurrency.
        self._user_concurrency = options.Matterbot.get('user_concurrency', 2)
        # Map of userid -> asyncio.Semaphore, populated lazily on first command
        # from each user via dict.setdefault() so concurrent first-time
        # creations don't race. Entries are never evicted; size is bounded
        # by the number of distinct users who have ever talked to the bot
        # since process start (small for a single-team deployment).
        self._user_semaphores = {}
        self.mmDriver = Driver(options={
            'url'       : options.Matterbot['host'],
            'port'      : options.Matterbot['port'],
            'login_id'  : options.Matterbot['username'],
            'token'     : options.Matterbot['password'],
            'basepath'  : options.Matterbot['basepath'],
            'scheme'    : options.Matterbot['scheme'],
            'auth'      : TokenAuth,
            #'debug'     : options.debug,
            'keepalive' : True,
            'keepalive_delay': 30,
            'websocket_kw_args': {'ping_interval': 5},
        })
        try:
            self.mmDriver.login()
        except Exception:
            log.exception("Mattermost server is unreachable. Perhaps it is down, or you might have misconfigured one or more setting(s). Shutting down!")
            return False
        self.me = self.mmDriver.users.get_user(user_id='me')
        log.info("Who am I: %s" % (self.me,))
        self.my_id = self.me['id']
        self.my_team_name = options.Matterbot['teamname']
        self.my_team_id = self.mmDriver.teams.get_team_by_name(self.my_team_name)['id']
        self.commands = {}
        self.binds = []
        self.channelmapping = {'idtoname': {}, 'nametoid': {}}
        self.channels = self.mmDriver.channels.get_channels_for_user(self.my_id,self.my_team_id)
        self.feedmap = self.load_feedmap()
        self.bindmap = self.load_bindmap()
        self.welcome_channel_members = self.start_welcome_channel()
        # Load any new modules. The loader lives in matterbot_core so that it
        # can be used, and tested, without a Mattermost connection.
        commanddir = options.Modules['commanddir']
        # Modules that cannot be imported are skipped, with why, for `@map status`.
        self._load_failures = {}
        matterbot_core.discover_commands(commanddir, self.commands, failed=self._load_failures)
        # Their saved binds, which bindmap.json keeps until the module loads again.
        self._unloaded_binds = {name: self.commands[name] for name in self._load_failures if name in self.commands}
        try:
            with open(options.Matterbot['bindmap'],'w') as f:
                json.dump(self.commands,f)
        except Exception:
            log.exception("An error occurred writing the bindmap file: %s" % (options.Matterbot['bindmap'],))
        # Resolve function calls and update the module help
        stale = matterbot_core.resolve_commands(commanddir, self.commands, failed=self._load_failures)
        if self._load_failures:
            log.warning(f"{len(self._load_failures)} command module(s) could not be imported and are not "
                        f"loaded: {', '.join(sorted(self._load_failures))}; `@map status` shows why")
        if stale:
            log.warning(f"Dropped {len(stale)} saved bindmap entr{'y' if len(stale) == 1 else 'ies'} "
                        f"with no loadable command module: {', '.join(stale)}")
        # Rebuilt from what is loaded: the saved bindmap's binds include those of
        # the dropped entries.
        self.binds = matterbot_core.binds_of(self.commands)
        # Only now: load_bindmap() replaces self.commands, so the registry the
        # runner reads each module's limits from has to be handed over last.
        self._runner.commands = self.commands
        if options.MCP.get('self_service') and self._runner.quota:
            threading.Thread(target=self._mcp_sync_forever, name='mb-mcp-sync', daemon=True).start()
            log.info("MCP self-service keys are on: channel membership is re-checked every "
                     f"{max(30, int(options.MCP.get('self_service_refresh', 300)))}s")

        # Optional AI analyst. Absent or disabled config => self.ai stays None, the
        # @ai bind is never registered, and every path above is untouched.
        self.ai = None
        # Set when the AI's lookups go to an MCP server instead of being run here.
        self._ai_mcp = None
        ai_config = getattr(options, 'AI', None) or {}
        if ai_config.get('enabled'):
            tools = ai_config.get('tools') or 'inprocess'
            if tools not in ('inprocess', 'mcp'):
                raise ValueError('AI.tools must be "inprocess" or "mcp"')
            if tools == 'mcp':
                import matterbot_mcpclient
                self._ai_mcp = matterbot_mcpclient.McpTools(
                    ai_config.get('mcp_url'), ai_config.get('mcp_key'),
                    timeout=ai_config.get('mcp_timeout') or matterbot_mcpclient.DEFAULT_TIMEOUT)
                log.info(f"AI analyst runs its lookups through the MCP server at {self._ai_mcp.url}")
            # Module-level global, not a local name: `import ai_analyst` here without
            # `global` would only bind inside __init__'s frame, and _ai_get_thread()
            # (a different method, called later) would NameError on
            # `ai_analyst.normalise_thread`. The import only executes on this path,
            # so a broken/absent ai_analyst.py still cannot stop a disabled bot.
            global ai_analyst
            import ai_analyst
            llm = ai_analyst.LLMClient(
                base_url=ai_config.get('base_url'),
                api_key=ai_config.get('api_key'),
                model=ai_config.get('model'),
                timeout=ai_config.get('timeout', 60),
                temperature=ai_config.get('temperature', 0),
                max_tokens=ai_config.get('max_tokens') or None,
                extra_body=ai_config.get('extra_body') or None,
                tool_mode=ai_config.get('tool_mode') or 'auto',
            )
            self.ai = ai_analyst.AIAnalyst(
                config=ai_config,
                get_registry=self._ai_registry,
                run_tool=self._ai_run_tool,
                get_thread=self._ai_get_thread,
                post=self._ai_post,
                is_allowed=self.isallowed_module,
                llm=llm,
                bot_id=self.my_id,
                note_lookup=self._ai_note if self._seen else None,
                seen_note=self._ai_seen if self._seen else None,
            )
            # Register the bind so handle_post's word scan matches it. Deliberately
            # NOT written to the bindmap: it belongs to no module.
            self.binds = sorted(set(self.binds + [self.ai.bind]))
            ai_modules = sorted(name for name, entry in self.commands.items() if entry.get('aitool'))
            log.info(f"AI analyst enabled on bind {self.ai.bind} (model {ai_config.get('model')}, "
                     f"tool mode {llm.tool_mode}, {len(ai_modules)} AI-enabled module(s): "
                     f"{', '.join(ai_modules) or 'none'})")
            if not ai_modules:
                log.warning("AI analyst has no modules it can call: no loaded command module "
                            "is marked @cmdutils.aitool")

    def run_forever(self):
        """Drive the Mattermost websocket, reconnecting on disconnect with
        exponential backoff. Without this loop, any websocket termination
        (network blip, MM restart, idle timeout) causes init_websocket to
        return and the process to exit silently."""
        backoff = 1.0
        max_backoff = 60.0
        healthy_after = 60.0  # a connection that lasted this long resets backoff
        while True:
            connected_at = time.monotonic()
            try:
                # Welcome-module reconcile pass — catches anyone who joined a
                # configured channel while the bot was offline. Optional: if the
                # welcome module isn't loaded, skip without error.
                try:
                    from welcome.welcome import reconcile as _welcome_reconcile
                    _welcome_reconcile(self.mmDriver, self.my_id)
                except ImportError:
                    pass
                except Exception:
                    log.exception("welcome.reconcile failed (continuing)")
                log.info("Connecting Mattermost websocket")
                # Python 3.14 removed the implicit loop creation in
                # asyncio.get_event_loop(); mattermostdriver.init_websocket
                # still relies on it (driver.py:150). Give this thread a fresh
                # event loop per attempt and close it afterwards — the driver
                # never closes it, so reusing/leaking loops across reconnects
                # would leak the loop's self-pipe file descriptors.
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                try:
                    self.mmDriver.init_websocket(self.handle_raw_message)
                finally:
                    loop.close()
                log.warning("Websocket loop returned (server closed connection?)")
            except KeyboardInterrupt:
                log.info("Interrupted — exiting")
                raise
            except Exception:
                log.exception("Websocket loop crashed")
            if time.monotonic() - connected_at >= healthy_after:
                backoff = 1.0
            else:
                backoff = min(backoff * 2, max_backoff)
            log.info(f"Reconnecting websocket in {backoff:.1f}s")
            time.sleep(backoff)

    def load_bindmap(self):
        try:
            bindmap = pathlib.Path(options.Matterbot['bindmap'])
            if bindmap.is_file():
                with open(options.Matterbot['bindmap']) as f:
                    self.commands = json.load(f)
                    for module in self.commands:
                        self.binds.extend(self.commands[module]['binds'])
                    log.info("Loaded existing bindmap file %s" % (options.Matterbot['bindmap']))
        except: # There is no existing command map, or it failed loading; create an empty map instead.
            raise

    def load_feedmap(self):
        try:
            feedmap = pathlib.Path(options.Matterbot['feedmap'])
            if feedmap.is_file():
                with open(options.Matterbot['feedmap']) as f:
                    log.info("Loaded existing feedmap file %s" % (options.Matterbot['feedmap']))
                    return json.load(f)
        except: # There is no existing feed map, or it failed loading; create an empty map instead.
            raise

    def start_welcome_channel(self):
        try:
            if options.Matterbot['welcome']:
                if options.Matterbot['welcome_channel']:
                    welcome_channel_id = options.Matterbot['welcome_channel']
                    if self.is_in_channel(welcome_channel_id):
                        channel_members = self.mmDriver.channels.get_channel_members(welcome_channel_id)
                        return [_['user_id'] for _ in channel_members]
        except Exception:
            log.exception("An error occurred updating the welcome channel state!")

    async def update_welcome_channel(self):
        try:
            if options.Matterbot['welcome']:
                if options.Matterbot['welcome_channel']:
                    welcome_channel_id = options.Matterbot['welcome_channel']
                    if self.is_in_channel(welcome_channel_id):
                        channel_members = self.mmDriver.channels.get_channel_members(welcome_channel_id)
                        return [_['user_id'] for _ in channel_members]
        except Exception:
            log.exception("An error occurred updating the welcome channel state!")

    async def update_bindmap(self):
        try:
            from commands import cmdutils
            self.bindmap = cmdutils.bindmap_entries(self.commands, keep=self._unloaded_binds)
            with open(options.Matterbot['bindmap'],'w') as f:
                json.dump(self.bindmap,f)
        except Exception:
            log.exception("An error occurred updating the `%s` bindmap file; config changes were not successfully saved!" % (options.Matterbot['bindmap'],))

    async def update_feedmap(self):
        try:
            self.newfeedmap = copy.deepcopy(self.feedmap)
            with open(options.Matterbot['feedmap'],'w') as f:
                json.dump(self.newfeedmap,f)
        except Exception:
            log.exception("An error occurred updating the `%s` feedmap file; config changes were not successfully saved!" % (options.Matterbot['feedmap'],))

    async def handle_raw_message(self, raw_json: str):
        try:
            data = json.loads(raw_json)
            asyncio.create_task(self.handle_message(data))
        except json.JSONDecodeError as e:
            log.error(f"Could not handle raw JSON {raw_json}: {e}")

    async def handle_message(self, message: dict):
        try:
            if 'event' in message:
                post_data = message['data']
                # Welcome-module hook: 'user_added' events arrive here with the
                # target channel in `broadcast.channel_id`, which is not threaded
                # into handle_event. Dispatch the welcome on_join directly so the
                # channel id is preserved. ImportError = welcome module not in
                # this deployment; silently skip.
                if message.get('event') == 'user_added':
                    broadcast = message.get('broadcast') or {}
                    join_user_id = post_data.get('user_id')
                    join_channel_id = broadcast.get('channel_id') or post_data.get('channel_id')
                    if join_user_id and join_channel_id:
                        try:
                            from welcome.welcome import on_join as _welcome_on_join
                            loop = asyncio.get_running_loop()
                            loop.run_in_executor(
                                self._runner.executor,
                                _welcome_on_join,
                                self.mmDriver, self.my_id, join_user_id, join_channel_id,
                            )
                        except ImportError:
                            pass
                        except Exception:
                            log.exception("welcome.on_join hook failed (user_added)")
                    # The bot itself was added: ask a bot admin how to set the channel up.
                    if join_user_id == self.my_id and join_channel_id and options.Matterbot.get('setup_on_join', False):
                        asyncio.create_task(self.setup_joined(join_channel_id, delay=matterbot_setup.JOIN_DELAY))
                if 'post' in post_data: # We're handling some kind of post, e.g. a channel message
                    await self.handle_post(post_data)
                else: # We're probably handling something administrative, such as channel adds/removals
                    await self.handle_event(post_data)
        except json.JSONDecodeError as e:
            log.error(f"Could not handle message {message}: {e}")

    async def log_message(self, userid, command, params, chaninfo, rootid):
        try:
            logline = None
            channame = chaninfo['name']
            myname = self.userid_to_username(self.my_id)
            if '__' in channame and userid in channame and self.my_id in channame:
                channame = f'Direct Message with me ({myname})'
            username = self.userid_to_username(userid)
            if options.Matterbot['logcmd']:
                logline = f'Channel: {channame} - User: {username} - Command: {command}'
            if options.Matterbot['logcmdparams']:
                if len(params):
                    logline += f' - Params: {params}'
            if logline:
                log.info(f'Command Logging -> {logline}')
        except:
            raise

    async def send_message(self, chanid, text, postid=None, uploads=None, props=None, attachments=None):
        try:
            channame = self.chanid_to_chaninfo(chanid)['name']
            log.info(f'Channel:{channame} <- Message: ({len(text)} chars)')
            max_len = options.Matterbot["msglength"]
            lines = text.split("\n")
            blocks = []
            i = 0
            header_rx = re.compile(r'^\s*\|?\s*[^|]+(?:\s*\|\s*[^|]+)+\s*\|?\s*$')
            separator_rx = re.compile(r'^\s*\|?\s*[:\-]+(?:\s*\|\s*[:\-]+)+\s*\|?\s*$')
            while i < len(lines):
                line = lines[i]
                if header_rx.match(line) and i + 1 < len(lines) and separator_rx.match(lines[i + 1]):
                    header = line.rstrip()
                    separator = lines[i + 1].rstrip()
                    i += 2
                    table_block = f"{header}\n{separator}"
                    while i < len(lines) and lines[i].strip() != "":
                        table_block += f"\n{lines[i].rstrip()}"
                        i += 1
                    while len(table_block) > max_len:
                        split_point = table_block.rfind("\n", 0, max_len)
                        if split_point == -1:
                            split_point = max_len
                        part = table_block[:split_point]
                        blocks.append(part)
                        table_block = f"{header}\n{separator}\n{table_block[split_point:].lstrip()}"
                    blocks.append(table_block)
                else:
                    if not blocks or len(blocks[-1]) + len(line) + 1 > max_len:
                        blocks.append(line.rstrip())
                    else:
                        blocks[-1] += "\n" + line.rstrip()
                    i += 1
            for idx, block in enumerate(blocks):
                opts = {"channel_id": chanid, "message": block, "root_id": postid}
                if idx == len(blocks) - 1 and uploads:
                    opts["file_ids"] = uploads
                if props:
                    # Post props carry the AI analyst's metadata (see ai_analyst.py):
                    # which posts are its narrative, and which are raw evidence that
                    # must never be replayed into the model's context.
                    #
                    # A long narrative is SPLIT across several posts above. Stamp each
                    # with its index so reconstruction can re-join them: without this,
                    # one reply comes back as N assistant turns and its tool budget is
                    # counted N times.
                    opts["props"] = dict(props)
                    opts["props"]["ai_part"] = idx
                if idx == len(blocks) - 1 and attachments:
                    # A card (matterbot_structured.render_card): once, under the last block.
                    opts.setdefault("props", {})["attachments"] = attachments
                self.mmDriver.posts.create_post(options=opts)
        except Exception:
            log.exception("Failed to send message")
            raise

    def channame_to_chanid(self, channame, teamid=None):
        try:
            if not teamid:
                teamid = self.my_team_id
            return self.mmDriver.channels.get_channel_by_name(teamid,channame)['id']
        except Exception as e:
            log.error(f"Could not map {channame} to chanid: {e}")
            return None

    def chanid_to_channame(self, chanid):
        try:
            return self.mmDriver.channels.get_channel(chanid)['name']
        except Exception as e:
            log.error(f"Could not map {chanid} to channame: {e}")
            return None

    def chanid_to_chandisplayname(self, chanid):
        try:
            return self.mmDriver.channels.get_channel(chanid)['display_name']
        except Exception as e:
            log.error(f"Could not map {chanid} to chandisplayname: {e}")
            return None

    def channame_to_chandisplayname(self, channame):
        try:
            return self.chanid_to_chandisplayname(self.channame_to_chanid(channame))
        except Exception as e:
            log.error(f"Could not map {channame} to chandisplayname: {e}")
            return None

    def channame_to_chaninfo(self, channame):
        if channame in self.channelmapping['nametoid']:
            return self.channelmapping['nametoid'][channame]
        else:
            try:
                chaninfo = self.mmDriver.channels.get_channel_by_name(self.my_team_id, channame)
            except Exception as e:
                log.error(f"Could not map {channame} to chaninfo: {e}")
                return None
            else:
                self.channelmapping['nametoid'][chaninfo['name']] = chaninfo
                self.channelmapping['idtoname'][chaninfo['id']]   = chaninfo
                return chaninfo

    def chanid_to_chaninfo(self, chanid):
        if chanid in self.channelmapping['idtoname']:
            return self.channelmapping['idtoname'][chanid]
        else:
            try:
                chaninfo = self.mmDriver.channels.get_channel(chanid)
            except Exception as e:
                log.error(f"Could not map {chanid} to chaninfo: {e}")
                return None
            else:
                self.channelmapping['nametoid'][chaninfo['name']] = chaninfo
                self.channelmapping['idtoname'][chaninfo['id']]   = chaninfo
                return chaninfo

    def userid_to_username(self, userid):
        try:
            return self.mmDriver.users.get_user(userid)['username']
        except Exception as e:
            log.error(f"Could not map {userid} to username: {e}")
            return None

    def isadmin(self, userid):
        try:
            userinfo = self.mmDriver.users.get_user(userid)
            roles = [_.lower() for _ in userinfo['roles'].split()]
            # botadmins entries can be EITHER a Mattermost role name (e.g.
            # 'system_admin') OR a Mattermost user id (opaque token). Role
            # names need case-insensitive matching against `roles` (which is
            # lowercased above); user ids are case-sensitive and must match
            # exactly. We normalize the role-name comparison to lowercase
            # but keep the userid comparison as-is.
            botadmins = options.Matterbot['botadmins'] or []
            normalized_roles = [str(e).lower() for e in botadmins]
            if any(role in roles for role in normalized_roles) or userid in botadmins:
                return True
        except Exception:
            log.exception("isadmin check failed; treating as non-admin")
            return None

    def is_in_channel(self, chanid, userid=None):
        if not userid:
            userid = self.my_id
        self.channels = self.mmDriver.channels.get_channels_for_user(userid, self.my_team_id)
        return True if chanid in [_['id'] for _ in self.channels] else False

    def isallowed_module(self, userid, module, chaninfo):
        """
        Check if we are in a channel or in a private chat
        > There are four types of channels: public channels, private channels, direct messages, and group messages.
        source: https://docs.mattermost.com/collaborate/channel-types.html
        'O' for a public channel, 'P' for a private channel, "D": Direct message channel (1:1), "G": Group message channel (group direct message)
        """
        channame = chaninfo['name']
        if chaninfo['type'] in ('O', 'P'):
            log.debug(f"Channel name: {chaninfo['name']}")
            chans = self.commands[module]['chans']
            if 'any' in chans or channame in chans:
                return True
        elif chaninfo['type'] in ('D', 'G'):
            """
            Check if a user is in one of the channels that are configured in the modules 'chans'
            """
            memberlist = []
            for channame in self.commands[module]['chans']:
                try:
                    page=0
                    while True:
                        channel_info = self.mmDriver.channels.get_channel_members(self.channame_to_chanid(channame), params={'page': page, 'per_page':200})
                        for channel in channel_info:
                            memberlist.append(channel['user_id'])
                        page+=1
                        if len(channel_info) == 0:
                            break
                    if userid in memberlist:
                        return True
                except Exception as e:
                    # Apparently the channel does not exist; perhaps it is spelled incorrectly or otherwise a misconfiguration?
                    log.error("An error occurred during channel parsing: %s\nTraceback: %s" % (str(e),traceback.format_exc()))
        log.info(f"User {userid} is not allowed to use {module} in {channame}.")
        return False

    async def feed_message(self, userid, post, params, chaninfo, rootid):
        self.feedmap = self.load_feedmap()
        command = post['message'].split()[0]
        chanid = post['channel_id']
        channame = chaninfo['name']
        username = self.userid_to_username(userid)
        messages = []
        if not params:
            if command in ('!feeds', '@feeds'):
                if chaninfo['type'] == 'D':
                    text =  "**Feeds do not work in direct messages.**\n"
                    messages.append(text)
                else:
                    enabled_feeds = set()
                    unclassified_feeds = set()
                    if len(self.feedmap):
                        text =  "**List of available topics for channel: `%s`**\n" % (self.channame_to_chandisplayname(channame,))
                        text += "\n"
                        text += f"\n| **Topics** ({len(self.feedmap['TOPICS'])}) | **Available Feeds** ({len(self.feedmap['MODULES'])}) |"
                        text += "\n| :- | :- |"
                        if 'TOPICS' in self.feedmap:
                            for topic in sorted(self.feedmap['TOPICS']):
                                availablefeeds = list(self.feedmap['TOPICS'][topic])
                                for module_name in self.feedmap['MODULES']:
                                    if 'NAME' in self.feedmap['MODULES'][module_name]:
                                        if channame in self.feedmap['MODULES'][module_name]['CHANNELS']:
                                            if module_name in availablefeeds:
                                                availablefeeds.remove(module_name)
                                            enabled_feeds.add(module_name)
                                if len(availablefeeds):
                                    availablefeeds_displaynames = set()
                                    for availablefeed in availablefeeds:
                                        displayname = availablefeed
                                        if 'ADMIN_ONLY' in self.feedmap['MODULES'][availablefeed]:
                                            displayname = availablefeed+r'(*)' if self.feedmap['MODULES'][availablefeed]['ADMIN_ONLY'] else availablefeed
                                        availablefeeds_displaynames.add(displayname)
                                    text += f"\n| {topic} | `"+"`, `".join(sorted(availablefeeds_displaynames))+"` |"
                        for module_name in self.feedmap['MODULES']:
                            if 'NAME' in self.feedmap['MODULES'][module_name]:
                                if 'TOPICS' not in self.feedmap['MODULES'][module_name]:
                                    unclassified_feeds.add(module_name)
                                else:
                                    if not len(self.feedmap['MODULES'][module_name]['TOPICS']):
                                        unclassified_feeds.add(module_name)
                        if len(unclassified_feeds):
                            unclassified_feeds_displaynames = set()
                            for unclassified_feed in unclassified_feeds:
                                displayname = unclassified_feed
                                if 'ADMIN_ONLY' in self.feedmap['MODULES'][unclassified_feed]:
                                    displayname = unclassified_feed+r'(*)' if self.feedmap['MODULES'][unclassified_feed]['ADMIN_ONLY'] else unclassified_feed
                                unclassified_feeds_displaynames.add(displayname)
                            text += "\n| Unclassified | `"+"`, `".join(sorted(unclassified_feeds_displaynames))+"` |"
                        text += "\n\n"
                        text += "*An asterisk after a module name indicates the feed can only be enabled/disabled by a MatterBot admin.*\n"
                        messages.append(text)
                    if len(enabled_feeds):
                        text = "Enabled feeds: `"+"` ,`".join(sorted(enabled_feeds))+f"` ({len(enabled_feeds)})"
                        messages.append(text)
                    else:
                        text = "There are no feeds enabled in this channel.\n"
                        messages.append(text)
        else:
            if command in options.Matterbot['feedcmds']:
                if not self.isadmin(userid):
                    if options.Matterbot['feedmode'].lower() == 'admin':
                        logging.warning(f"User {username} ({userid}) attempted to use a feed (un)subscribe command without proper authorization.")
                        text = "@" + username + ", you do not have permission to (un)subscribe from/to feeds."
                        messages.append(text)
                if self.isadmin(userid) or options.Matterbot['feedmode'].lower() == 'user':
                    all_channel_types = [self.chanid_to_channame(_['id']) for _ in self.mmDriver.channels.get_channels_for_user(self.my_id,self.my_team_id) if self.is_in_channel(_['id'])]
                    my_channels = [_ for _ in all_channel_types if self.my_id not in _]
                    if channame not in my_channels:
                        text = f"@{username}, you cannot have feeds in a Direct Message window."
                        messages.append(text)
                    else:
                        feeds_to_consider = set()
                        if params[0] == '*':
                            feeds_to_consider = self.feedmap['MODULES']
                        else:
                            for param in params[0:]:
                                param = param.lower()
                                lowercase_topics = {_.lower(): _ for _ in self.feedmap['TOPICS']}
                                if param in lowercase_topics:
                                    topic_key = lowercase_topics[param]
                                    for module_name in self.feedmap['TOPICS'][topic_key]:
                                        feeds_to_consider.add(module_name)
                                else:
                                    feeds_to_consider.add(param)
                        switched_feeds = set()
                        blocked_feedchanges = set()
                        if len(params):
                            if command in ('!unsub', '!unsubscribe', '@unsub', '@unsubscribe'):
                                mode = 'disable'
                            elif command in ('!sub', '!subscribe', '@sub', '@subscribe'):
                                mode = 'enable'
                            for module_name in feeds_to_consider:
                                if module_name in self.feedmap['MODULES']:
                                    ADMIN_ONLY = self.feedmap['MODULES'][module_name]['ADMIN_ONLY'] if 'ADMIN_ONLY' in self.feedmap['MODULES'][module_name] else True
                                    if not ADMIN_ONLY or self.isadmin(userid):
                                        if mode == 'enable':
                                            if 'NAME' in self.feedmap['MODULES'][module_name]:
                                                if channame not in self.feedmap['MODULES'][module_name]['CHANNELS']:
                                                    self.feedmap['MODULES'][module_name]['CHANNELS'].append(channame)
                                                    switched_feeds.add(module_name)
                                        elif mode == 'disable':
                                            if 'NAME' in self.feedmap['MODULES'][module_name]:
                                                if channame in self.feedmap['MODULES'][module_name]['CHANNELS']:
                                                    self.feedmap['MODULES'][module_name]['CHANNELS'].remove(channame)
                                                    switched_feeds.add(module_name)
                                    else:
                                        blocked_feedchanges.add(module_name)
                            if len(blocked_feedchanges):
                                logging.warning(f"User {username} ({userid}) attempted an (un)subscribe from/to `"+"`, `".join(blocked_feedchanges)+f"` in `{channame}` without authorization.")
                                text = f"@{username}, you do not have permission to (un)subscribe from/to `"+"`, `".join(blocked_feedchanges)+f"` in `{channame}`."
                                messages.append(text)
                            if len(switched_feeds):
                                logging.info(f"User {username} ({userid}) (un)subscribed from/to in `{channame}`: `"+"`, `".join(switched_feeds)+"`.")
                                text = f"@{username}, the following feeds were {mode}d in `{channame}`: `"+"`, `".join(switched_feeds)+"`."
                                messages.append(text)
                            await self.update_feedmap()
                elif not self.isadmin(userid) and options.Matterbot['feedmode'].lower() == 'admin':
                    text = f"@{username}, feed (un)subscription is restricted to administrators in the current bot configuration."
                    messages.append(text)
                else:
                    text = f"@{username}, how did you end up here?"
                    messages.append(text)
        if len(messages):
            for message in messages:
                await self.send_message(chanid, message, rootid)

    async def bind_message(self, userid, post, params, chaninfo, rootid):
        command = post['message'].split()[0]
        chanid = post['channel_id']
        channame = chaninfo['name']
        username = self.userid_to_username(userid)
        messages = []
        if not params:
            if command in ('!map', '@map'):
                # Built in matterbot_help.py, where it can be tested; it comes as a card.
                admin = self.isadmin(userid)
                listed = {module: self.commands[module] for module in self.commands if 'binds' in self.commands[module]}
                available = {module: listed[module] for module in listed
                             if self.isallowed_module(userid, module, chaninfo)}
                result = matterbot_help.module_map(
                    available,
                    unbound={module: listed[module] for module in listed if module not in available} if admin else None,
                    channel=None if chaninfo['type'] == 'D' else channame,
                    admin_hint=matterbot_admin.ADMIN_HINT if admin else None,
                    help_cmd=options.Matterbot['helpcmds'][0])
                await self._send_result(chanid, result, rootid, listing=True)
        else:
            # The logic is in matterbot_admin.py, where it can be tested.
            if not self.isadmin(userid):
                logging.warning(f"User {username} ({userid}) attempted to use a bind command without proper authorization.")
                messages.append("@" + username + ", you do not have permission to bind commands.")
            elif command in ('!map', '@map'):
                if params[0].lower() != 'status':
                    messages.append(f"`{command}` lists the modules. `{command} status` shows which are not ready to use.")
                elif chaninfo['type'] != 'D':
                    # The overview names every channel a module is bound to.
                    messages.append("@" + username + ", the module status is shown in a direct message to me, not in a channel.")
                else:
                    # A card, like `!map`: sent here, not with the messages below.
                    await self._send_result(chanid, self._module_status(params[1:]), rootid)
            else:
                all_channel_types = [self.chanid_to_channame(_['id']) for _ in self.mmDriver.channels.get_channels_for_user(self.my_id,self.my_team_id) if self.is_in_channel(_['id'])]
                my_channels = [_ for _ in all_channel_types if self.my_id not in _]
                if channame not in my_channels:
                    messages.append("@" + username + ", you cannot bind commands to direct message windows.")
                else:
                    # A module by name, or a group: `all` (or `*`), `free`, `paid`.
                    enable = command in ('!bind', '@bind')
                    outcome = matterbot_admin.rebind(self.commands, channame, params, enable,
                                                     paid=options.MCP.get('paid_modules'))
                    messages.append(matterbot_admin.rebind_text(outcome, enable, self.channame_to_chandisplayname(channame)))
                    if outcome['changed']:
                        await self.update_bindmap()
        if len(messages):
            for message in messages:
                await self.send_message(chanid, message, rootid)

    def _module_status(self, names):
        """`!map status ...`: which modules are not ready to use, for a bot admin."""
        commanddir = options.Modules['commanddir']
        try:
            joined = {channel['name'] for channel in
                      self.mmDriver.channels.get_channels_for_user(self.my_id, self.my_team_id)}
        except Exception:
            log.exception("Module status: could not ask Mattermost which channels I am in")
            joined = None
        rows = matterbot_admin.module_status(
            self.commands, lambda module: matterbot_core.command_settings(commanddir, module),
            joined=joined, paid=options.MCP.get('paid_modules'))
        return matterbot_admin.status_result(rows, names, failed=self._load_failures)

    # --- Setting up a channel (matterbot_setup) ----------------------------------------

    def _command_words(self):
        """Every word that starts a command: a direct message that starts with
        one is that command, not an answer to a setup."""
        words = set(self.binds) | set(MCP_COMMANDS) | set(matterbot_seen.COMMANDS) | set(matterbot_setup.COMMANDS)
        for key in ('helpcmds', 'mapcmds', 'feedcmds'):
            words.update(options.Matterbot.get(key) or [])
        return {str(word).lower() for word in words}

    def _dm_channel(self, userid):
        """The id of the direct message channel with a user."""
        return self.mmDriver.channels.create_direct_message_channel(options=[self.my_id, userid])['id']

    def _welcome(self):
        """The welcome module's (command, welcome) modules, or None when it is not loaded."""
        if 'welcome' not in self.commands or 'welcome' in self._load_failures:
            return None
        try:
            prefix = matterbot_core.prepare_import_path(options.Modules['commanddir'])[1]
            return (importlib.import_module(f'{prefix}.welcome.command'),
                    importlib.import_module(f'{prefix}.welcome.welcome'))
        except Exception:
            log.exception("Setup: the welcome module could not be imported")
            return None

    def _setup_context(self, chaninfo):
        """What a setup of this channel needs to know (matterbot_setup.Context)."""
        listed = {module: entry for module, entry in self.commands.items() if 'binds' in entry}
        try:
            feedmap = self.load_feedmap() or {}
        except Exception:
            log.exception("Setup: could not read the feedmap; not asking about feeds")
            feedmap = {}
        return matterbot_setup.Context(
            channel=chaninfo.get('display_name') or chaninfo['name'],
            commands=listed,
            paid=options.MCP.get('paid_modules'),
            bound=[module for module, entry in listed.items() if chaninfo['name'] in (entry.get('chans') or [])],
            topics=feedmap.get('TOPICS') or {},
            feeds=[name for name, entry in (feedmap.get('MODULES') or {}).items() if 'NAME' in entry],
            welcome=self._welcome() is not None,
        )

    async def setup_joined(self, chanid, adder=None, asked_by=None, delay=0):
        """Start setting up a channel: when the bot was added to it (`adder`, if
        known), or when a bot admin typed `!setup` there (`asked_by`). The
        questions go to a bot admin, in a direct message. `delay`: see
        matterbot_setup.JOIN_DELAY."""
        try:
            if delay:
                await asyncio.sleep(delay)
            chaninfo = self.chanid_to_chaninfo(chanid)
            if not chaninfo or chaninfo.get('type') not in ('O', 'P'):
                return
            admin = asked_by
            if not admin:
                if not adder:
                    try:
                        adder = matterbot_setup.adder_of(
                            self.mmDriver.posts.get_posts_for_channel(chanid, params={'per_page': 30}), self.my_id)
                    except Exception:
                        log.exception(f"Setup: could not read who added me to '{chaninfo['name']}'")
                if adder and self.isadmin(adder):
                    admin = adder
                else:
                    admin = next(iter(matterbot_setup.admin_ids(options.Matterbot.get('botadmins'))), None)
            ctx = self._setup_context(chaninfo)
            if not admin:
                log.warning(f"I was added to '{chaninfo['name']}' ({chanid}) and Matterbot.botadmins names no bot "
                            "admin by user id to ask how to set it up. A bot admin can type `!setup` there.")
                if adder:
                    await self.send_message(self._dm_channel(adder), matterbot_setup.unattended(ctx), '')
                return
            session, new = self._setup.start(chanid, chaninfo['name'], admin, matterbot_setup.next_step(None, ctx, {}),
                                             added_by=adder, answers={'asked': True} if asked_by else None)
            if not new:
                if asked_by:
                    mine = session.admin_id == asked_by and not session.queued
                    await self.send_message(self._dm_channel(asked_by),
                                            matterbot_setup.busy(ctx, session.step if mine else None), '')
                return
            if session.queued:
                current = self._setup.active(admin)
                await self.send_message(self._dm_channel(admin),
                                        matterbot_setup.waiting(ctx, current.channel_name if current else '?'), '')
            else:
                await self._setup_begin(session, ctx)
        except Exception:
            log.exception(f"Setup of channel {chanid} could not start")

    async def _setup_begin(self, session, ctx=None):
        """Ask the first question of a setup that has just become the admin's active one."""
        if ctx is None:
            chaninfo = self.chanid_to_chaninfo(session.channel_id)
            if not chaninfo:
                following = self._setup.finish(session.channel_id)
                if following:
                    await self._setup_begin(following)
                return
            ctx = self._setup_context(chaninfo)
        by = None
        if session.added_by and session.added_by != session.admin_id:
            by = self.userid_to_username(session.added_by)
        text = (matterbot_setup.intro(ctx, by=by, asked=bool((session.answers or {}).get('asked')))
                + '\n\n' + matterbot_setup.prompt(session.step, ctx))
        await self.send_message(self._dm_channel(session.admin_id), text, '')

    async def setup_message(self, userid, chaninfo, rootid):
        """`!setup` in a channel: a bot admin starts its setup, answered in a direct message."""
        username = self.userid_to_username(userid)
        if not self.isadmin(userid):
            text = f"@{username}, only a bot admin can set up a channel."
        elif chaninfo.get('type') not in ('O', 'P'):
            text = "`!setup` goes in the channel to set up, not in a direct message."
        else:
            await self.setup_joined(chaninfo['id'], asked_by=userid)
            text = f"@{username}, the questions are in a direct message."
        await self.send_message(chaninfo['id'], text, rootid)

    async def setup_answer(self, userid, dm, message):
        """A direct message from a bot admin, as the answer to their setup.
        Returns False when they have no setup, so the message is handled as usual."""
        try:
            session = self._setup.active(userid)
            if not session:
                queued = self._setup.promote(userid)
                if not queued:
                    return False
                await self._setup_begin(queued)
                return True
            chaninfo = self.chanid_to_chaninfo(session.channel_id)
            if not chaninfo:
                await self.send_message(dm, matterbot_setup.removed(session.channel_name), '')
                following = self._setup.finish(session.channel_id)
                if following:
                    await self._setup_begin(following)
                return True
            ctx = self._setup_context(chaninfo)
            outcome = matterbot_setup.answer(session, message, ctx)
            for name, value in outcome.actions:
                if not await self._setup_act(name, value, session, chaninfo, dm):
                    # Not done: the same question again, and nothing recorded.
                    await self.send_message(dm, matterbot_setup.prompt(session.step, ctx), '')
                    return True
            await self.send_message(dm, outcome.text, '')
            if outcome.step:
                self._setup.advance(session.channel_id, outcome.step, outcome.answers)
            else:
                following = self._setup.finish(session.channel_id)
                if following:
                    await self._setup_begin(following)
            return True
        except Exception:
            log.exception("Setup: could not handle an answer")
            return False

    async def _setup_act(self, name, value, session, chaninfo, dm):
        """Carry out one action of a setup answer (matterbot_setup.Outcome). Returns whether it worked."""
        channame = chaninfo['name']
        display = chaninfo.get('display_name') or channame
        if name == 'bind':
            outcome = matterbot_admin.rebind(self.commands, channame, value, True, paid=options.MCP.get('paid_modules'))
            if outcome['changed']:
                await self.update_bindmap()
            await self.send_message(dm, matterbot_admin.rebind_text(outcome, True, display), '')
            return True
        if name == 'subscribe':
            self.feedmap = self.load_feedmap() or {}
            added = matterbot_setup.subscribe(self.feedmap, channame, value)
            if added:
                await self.update_feedmap()
            await self.send_message(dm, matterbot_setup.subscribed_text(added, display), '')
            return True
        if name in ('welcome', 'delivery'):
            # Through `@welcome` itself, so its own checks and bookkeeping apply.
            welcome = self._welcome()
            if not welcome:
                await self.send_message(dm, "The welcome module is not loaded, so I cannot set a welcome.", '')
                return False
            command, store = welcome
            params = ['set', value] if name == 'welcome' else ['delivery', value]
            result = await asyncio.get_running_loop().run_in_executor(
                self._runner.executor, command.process, '@welcome', channame,
                self.userid_to_username(session.admin_id), params, [], self.mmDriver)
            texts = [m.get('text') for m in (result or {}).get('messages') or [] if m.get('text')]
            if texts:
                await self.send_message(dm, '\n'.join(texts), '')
            try:
                config = store.get_config(chaninfo['id'])
            except Exception:
                log.exception("Setup: could not read the welcome back")
                return False
            return bool(config) and config.get('message' if name == 'welcome' else 'delivery') == value
        if name == 'status':
            await self._send_result(dm, self._module_status(value), '')
            return True
        log.error(f"Setup: unknown action {name!r}")
        return False

    async def setup_removed(self, chanid):
        """The bot was removed from a channel: drop its setup, and start the admin's next."""
        try:
            dropped, following = self._setup.forget(chanid)
            if dropped and not dropped.queued:
                await self.send_message(self._dm_channel(dropped.admin_id),
                                        matterbot_setup.removed(dropped.channel_name), '')
            if following:
                await self._setup_begin(following)
        except Exception:
            log.exception(f"Setup: could not drop the setup of channel {chanid}")

    def _mcp_store(self):
        return matterbot_keys.KeyStore(self._runner.quota.path)

    def _mcp_grants(self, userids):
        """{userid: [modules]}: what each user's own MCP key may call, as of now.

        The rule of isallowed_module() for a direct message, for the modules the
        MCP server can expose: a module is yours if you are a member of a
        channel it is bound to. A deactivated user gets nothing. Blocking: it
        asks Mattermost for the members of every such channel, once, however
        many users are asked about.
        """
        import matterbot_mcp
        exposable = matterbot_mcp.exposable(options.Modules['commanddir'], options.MCP)
        bindings = {module: list(self.commands[module].get('chans') or [])
                    for module in exposable if module in self.commands}
        members = {}
        for channel in {name for channels in bindings.values() for name in channels if name != 'any'}:
            chanid = self.channame_to_chanid(channel)
            members[channel] = self._channel_members(chanid) if chanid else set()
        grants = {}
        for userid in userids:
            active = not self.mmDriver.users.get_user(userid).get('delete_at')
            grants[userid] = matterbot_keys.granted_modules(userid, bindings, members) if active else []
        return grants

    def _channel_members(self, chanid):
        """The user ids of a channel's members. Raises if the bot may not read them (it left)."""
        members, page = set(), 0
        while True:
            batch = self.mmDriver.channels.get_channel_members(chanid, params={'page': page, 'per_page': 200})
            if not batch:
                return members
            members.update(member['user_id'] for member in batch)
            page += 1

    def _seen_access(self, userids):
        """{userid: {channel id: name}}: the channels whose lookups each user's own MCP key may see.

        Worked out in matterbot_seen.channel_access(). Nothing for a deactivated
        user, and nothing for anyone when recording is off or the check fails:
        those keys then see no channel's lookups until a check succeeds.
        """
        if not self._seen:
            return {}
        try:
            active = [userid for userid in userids if not self.mmDriver.users.get_user(userid).get('delete_at')]
            return matterbot_seen.channel_access(self._seen, active, self._channel_members,
                                                 self._seen_channel_name)
        except Exception:
            log.exception("mcp: the channels of self-service keys could not be checked; they see no "
                          "channel's lookups until a check succeeds")
            return {}

    def _mcp_sync_forever(self):
        """Keep the modules of self-service keys in step with channel membership,
        and the channels whose lookups they may see (`seen_before`).

        The MCP server holds no Mattermost credential, so it cannot check this
        itself: it trusts what is written here, for MCP.self_service_grant
        seconds. If a check fails nothing is written, and the keys open nothing
        once that time is up.
        """
        interval = max(30, int(options.MCP.get('self_service_refresh', 300)))
        while True:
            time.sleep(interval)
            try:
                store = self._mcp_store()
                owners = store.owners()
                if owners:
                    channels = self._seen_access(owners)
                    for userid, modules in self._mcp_grants(owners).items():
                        store.refresh(userid, modules, channels.get(userid, {}))
            except Exception:
                log.exception("mcp: self-service keys could not be re-checked; they open nothing "
                              "until a check succeeds")

    async def mcp_message(self, userid, params, chaninfo, rootid):
        """`@mcp ...`: the keys of the MCP server (matterbot_keys.py).

        `issue|list|revoke|usage` are for bot admins. `key` is for any user, if
        MCP.self_service is on. Only in a direct message: the answer to `issue`
        and to `key` IS the key.
        """
        chanid = chaninfo['id']
        username = self.userid_to_username(userid)
        loop = asyncio.get_running_loop()
        self_service = bool(options.MCP.get('self_service'))
        if chaninfo['type'] != 'D':
            text = f"@{username}, MCP keys are managed in a direct message to me, not in a channel."
        elif not self._runner.quota:
            text = "MCP keys are kept in `Modules.statefile`, and it is switched off in the configuration."
        elif params and params[0].lower() == 'key':
            if not self_service:
                text = f"@{username}, you cannot request an MCP key yourself here. Ask a bot admin for one."
            else:
                def own_key():
                    import matterbot_mcp
                    try:
                        # Only a new key needs the channels looked up.
                        modules = self._mcp_grants([userid])[userid] if len(params) == 1 else []
                    except Exception:
                        log.exception(f"mcp: could not work out the modules of user {userid}")
                        return "I could not check which channels you are in. Try again in a moment."
                    return matterbot_keys.self_command(
                        self._mcp_store(), params[1:], userid, username, modules,
                        defaults=matterbot_mcp.key_defaults(options.MCP))
                text = await loop.run_in_executor(None, own_key)
        elif not self.isadmin(userid):
            logging.warning(f"User {username} ({userid}) attempted to use an MCP key command without proper authorization.")
            text = matterbot_keys.SELF_USAGE if self_service else f"@{username}, you do not have permission to manage MCP keys."
        else:
            def work():
                import matterbot_mcp
                return matterbot_keys.admin_command(
                    self._mcp_store(), params, actor=username,
                    known=matterbot_mcp.exposable(options.Modules['commanddir'], options.MCP),
                    defaults=matterbot_mcp.key_defaults(options.MCP),
                    paid=options.MCP.get('paid_modules'))
            text = await loop.run_in_executor(None, work)
        await self.send_message(chanid, text, rootid)

    async def seen_message(self, userid, params, chaninfo, rootid):
        """`@seen <indicator>`: who looked it up before, and where (matterbot_seen).

        What may be shown is decided there; this only asks Mattermost what it
        needs: in a direct message, whether the asker is a member of each
        channel that has records.
        """
        chanid = chaninfo['id']
        username = self.userid_to_username(userid)
        base = self._seen_permalink

        def work():
            member_of = matterbot_seen.membership(
                lambda channel: self.mmDriver.channels.get_channel_member(channel, userid), known={chanid})
            return matterbot_seen.answer(
                self._seen, params, chanid, chaninfo['type'] == 'D', member_of,
                own_keys={matterbot_keys.SELF_PREFIX + str(username).lower()} if username else set(),
                channel_name=self._seen_channel_name, user_name=self.userid_to_username,
                permalink=(lambda post: base + post) if base else None)
        result = await asyncio.get_running_loop().run_in_executor(None, work)
        for message in result.get('messages', []):
            card = message.get('card') if options.Matterbot.get('cards', True) else None
            if card:
                await self.send_message(chanid, card['text'], rootid, attachments=card['attachments'])
            else:
                await self.send_message(chanid, message.get('text') or '', rootid)

    def _seen_channel_name(self, chanid):
        chaninfo = self.chanid_to_chaninfo(chanid) or {}
        if chaninfo.get('type') == 'D':
            return 'direct message'
        return chaninfo.get('display_name') or chaninfo.get('name')

    def _mcp_help(self, userid, chaninfo):
        """The help for `@mcp` as this user can use it here, or '' if they cannot."""
        return matterbot_keys.help_text(
            chaninfo['type'] == 'D', bool(self._runner.quota),
            self.isadmin(userid), bool(options.MCP.get('self_service')))

    async def help_message(self, userid, params, chaninfo, rootid):
        # What the help says is built in matterbot_help.py, where it can be tested;
        # it comes as a card, like a module's lookup.
        chanid = chaninfo['id']
        params = [_.lower() for _ in params]
        mcp_help = self._mcp_help(userid, chaninfo)
        allowed = [module for module in self.commands if self.isallowed_module(userid, module, chaninfo)]
        if not params:
            # The analyst, @seen and @mcp are no modules: they are named where they work.
            result = matterbot_help.overview(
                {module: self.commands[module]['binds'] for module in allowed},
                help_cmd=options.Matterbot['helpcmds'][0],
                map_cmd=next((_ for _ in options.Matterbot['mapcmds'] if _.endswith('map')), '!map'),
                ai=self.ai.bind if self.ai else None,
                seen=matterbot_seen.COMMANDS[1] if self._seen else None,
                mcp=MCP_COMMANDS[1] if mcp_help else None)
        else:
            builtins = []
            if self.ai and self.ai.bind in params:
                # The text is built in ai_analyst.py, where it can be tested.
                builtins.append((self.ai.bind, self.ai.help_text()))
            if set(params) & set(MCP_COMMANDS):
                # The text is built in matterbot_keys.py, where it can be tested; '' if not for this user here.
                builtins.append((next(_ for _ in params if _ in MCP_COMMANDS), mcp_help))
            if self._seen and set(params) & set(matterbot_seen.COMMANDS):
                builtins.append((next(_ for _ in params if _ in matterbot_seen.COMMANDS), matterbot_seen.USAGE))
            result = matterbot_help.command_help(
                params, {module: self.commands[module] for module in allowed
                         if set(params) & set(self.commands[module]['binds'])},
                builtins, help_cmd=options.Matterbot['helpcmds'][0])
            if result is None:
                return
        # Only the overview lists every module: the help of a command stays a card.
        await self._send_result(chanid, result, rootid, listing=not params)

    async def _send_result(self, chanid, result, rootid, listing=False):
        """A structured result the bot wrote itself, as a card unless Matterbot.cards is off.

        `listing`: the `!help` overview or `!map`, the two that list every module; these are
        text with Matterbot.help_cards off as well."""
        cards = options.Matterbot.get('cards', True)
        if listing:
            cards = cards and options.Matterbot.get('help_cards', True)
        for message in matterbot_structured.to_legacy(result)['messages']:
            card = message.get('card') if cards else None
            if card:
                await self.send_message(chanid, card['text'], rootid, attachments=card['attachments'])
            else:
                await self.send_message(chanid, message['text'], rootid)

    async def handle_event(self, event: dict):
        eventtype = event['type'] if 'type' in event else None
        chanid = event['channel_id'] if 'channel_id' in event else None
        if chanid:
            channame = self.channelmapping['idtoname'][chanid]['name'] if chanid in self.channelmapping['idtoname'] else None
        else:
            channame = None
        userid = event['user_id'] if 'user_id' in event else None
        if userid:
            username = self.userid_to_username(userid)
        if not eventtype: # Not a regular type of event, check for the various types
            if 'remover_id' in event and 'user_id' in event: # Removed from a channel!
                if 'user_id' == self.my_id:
                    username = self.userid_to_username(userid)
                    if channame:
                        for modulename in self.commands:
                            if channame in self.commands[modulename]['chans']:
                                self.commands[modulename]['chans'].remove(channame)
                                log.info(f"I was just removed from the '{channame}' ({chanid}) channel by '{username}' ({userid}). Existing module bindings for the channel were removed the config file.")
                        await self.update_bindmap()
            # The bot itself removed from a channel: drop a setup still waiting for
            # its answers. Module bindings are left as they are. The copy of
            # `user_removed` the removed user gets has the channel and no user_id.
            if 'remover_id' in event and chanid and 'user_id' not in event:
                await self.setup_removed(chanid)
            if (options.Matterbot['welcome'] and len(event) == 2 and 'team_id' in event and 'user_id' in event) or \
                (options.Matterbot['welcome'] and len(event) == 2 and 'remover_id' in event and 'user_id' in event):
                old_members = self.welcome_channel_members
                self.welcome_channel_members = await self.update_welcome_channel()
                if len(self.welcome_channel_members) > len(old_members):
                    difference = list(set(self.welcome_channel_members) - set(old_members))
                    channel_change = 'joined'
                elif len(old_members) > len(self.welcome_channel_members):
                    difference = list(set(old_members) - set(self.welcome_channel_members))
                    channel_change = 'left'
                else:
                    difference = None
                if difference:
                    if options.Matterbot['welcome_channel']:
                        welcome_channel = options.Matterbot['welcome_channel']
                    if options.Matterbot['welcome_banner']:
                        welcome_banner = options.Matterbot['welcome_banner']
                    if welcome_channel and welcome_banner:
                        if channel_change == 'joined':
                            usernames = ['@'+self.userid_to_username(_) for _ in difference]
                            text = ", ".join(usernames)+": "+welcome_banner+"\n"
                            if options.Matterbot['welcome_file']:
                                welcome_file = options.Matterbot['welcome_file']
                                welcome_message = pathlib.Path(welcome_file)
                                if welcome_message.is_file():
                                    try:
                                        with open(welcome_file) as f:
                                            text += f.read()
                                    except Exception:
                                        log.exception(f"The welcome message file {welcome_file} could not be read!")
                            await self.send_message(welcome_channel, text)


    def _semaphore_for(self, userid):
        # setdefault is atomic in CPython for the dict op, so two coroutines
        # racing on the same first-time userid get the same Semaphore back
        # (one freshly-constructed instance may be discarded — harmless).
        return self._user_semaphores.setdefault(
            userid, asyncio.Semaphore(self._user_concurrency)
        )

    async def run_module(self, module, command, channame, username, params, files, conn):
        """Execute a command module and RETURN its result dict, without posting.

        Run the (synchronous) module handler in a thread so it cannot block the
        asyncio event loop. The caller's asyncio.timeout is what bounds wall-clock
        duration; this await is the yield point that lets it fire.

        Two callers: call_module(), which posts the result to the channel, and the
        AI analyst's tool executor, which feeds it back to the model instead. One
        runner means both share the thread pool, and a module never has to know
        which one invoked it.
        """
        return await self._runner.run(
            self.commands[module]['process'],
            command, channame, username, params, files, conn,
            module=module,
        )

    # --- AI analyst plumbing -------------------------------------------------
    # ai_analyst.py owns the agent loop; this is the only glue. Each callback is a
    # seam the unit tests replace with a stub -- which is why none of the code below
    # does anything but adapt shapes. Keep it that way: matterbot.py cannot be
    # imported under the dependency-free CI runner, so logic that lands here is
    # logic that does not get tested.

    def _ai_registry(self):
        """The command registry, in the shape ai_analyst.build_tool_definitions wants.

        In MCP mode, only the modules the MCP server will also run for the AI's
        key. The server's list can take modules away; it cannot add one.
        """
        registry = matterbot_core.tool_registry(self.commands)
        if self._ai_mcp:
            return self._ai_mcp.filter(registry)
        return registry

    async def _ai_run_tool(self, module, command, channame, username, params):
        """Run one module for the AI and return its text. Never raises, never leaks.

        The result is fed into the model's context and, in `full` mode, posted.
        The timeout, the error handling and the reason neither may leak are in
        matterbot_core.CommandRunner.run_text().

        In MCP mode the module is not run here: the MCP server is asked to, and
        matterbot_mcpclient.McpTools.call() keeps the same promises.
        """
        if self._ai_mcp:
            return await self._ai_mcp.call_outcome(module, *params[:2])
        # (text, status): the status is for the lookup record (_ai_note).
        return await self._runner.run_outcome(
            module, self.commands[module]['process'],
            command, channame, username, params, conn=self.mmDriver)

    async def _ai_note(self, ctx, module, value, kind, status):
        """One lookup of the analyst, added to the record of the post it answers (matterbot_seen)."""
        await asyncio.get_running_loop().run_in_executor(None, functools.partial(
            self._seen.note, value, kind, self.ai.bind, module, status, ctx['chanid'], ctx['post_id'],
            ctx['userid'], name=ctx['username']))

    async def _ai_seen(self, ctx, values, thread):
        """What the analyst is told of earlier lookups in this channel, outside this thread (matterbot_seen)."""
        return await asyncio.get_running_loop().run_in_executor(None, functools.partial(
            matterbot_seen.analyst_note, self._seen, values, ctx['chanid'], thread,
            user_name=self.userid_to_username))

    async def _ai_get_thread(self, rootid, exclude_post_id=None):
        """The thread, oldest-first, minus the post being answered."""
        loop = asyncio.get_running_loop()
        thread = await loop.run_in_executor(
            self._runner.executor, self.mmDriver.posts.get_thread, rootid)
        # Ordering/filtering lives in ai_analyst so it is testable.
        return ai_analyst.normalise_thread(thread, exclude_post_id)

    async def _ai_post(self, chanid, text, rootid, props=None):
        await self.send_message(chanid, text, rootid, None, props)

    async def call_module(self, module, command, channame, rootid, username, params, files, conn):
        """Run a module and post what it says. Returns how it went, as run_outcome() says it."""
        try:
            chanid = self.channame_to_chanid(channame)
            result = await self.run_module(module, command, channame, username, params, files, conn)
            # Command logging: see config.defaults.yaml for clarification
            if result and 'messages' in result:
                for message in result['messages']:
                    uploads = []
                    if 'text' in message:
                        text = message['text']
                    if 'uploads' in message:
                        if message['uploads'] is not None:
                            uploads = []
                            for upload in message['uploads']:
                                filename = upload['filename']
                                payload = upload['bytes']
                                if not isinstance(payload, (bytes, bytearray)):
                                    payload = payload.encode()
                                file_id = conn.files.upload_file(
                                    channel_id=chanid,
                                    files={'files': (filename, payload)}
                                )['file_infos'][0]['id']
                                uploads.append(file_id)
                    # A structured result also comes as a card; the channel shows it
                    # unless Matterbot.cards is off. The analyst and MCP clients read
                    # the text either way.
                    card = message.get('card') if options.Matterbot.get('cards', True) else None
                    if card:
                        await self.send_message(chanid, card['text'], rootid, uploads or None,
                                                attachments=card['attachments'])
                    else:
                        await self.send_message(chanid, text, rootid, uploads or None)
            return 'ok' if matterbot_core.result_text(result) else 'empty'
        except matterbot_core.QuotaExceeded as refused:
            # Not an error: the module was deliberately not called.
            log.warning(f"call_module: module={module} not run for user={username}: {refused}")
            await self.send_message(chanid, str(refused), rootid)
            return 'limited'
        except Exception as e:
            log.exception(f"call_module: error dispatching module={module}")
            text = "An error occurred during the %s module call: `%s`" % (str(module), str(e))
            await self.send_message(chanid, text, rootid)
            return 'error'

    async def acknowledge(self, post):
        """React to the message that asked, so its writer sees the bot is working on it."""
        setting = options.Matterbot.get('working_reaction', matterbot_core.DEFAULT_WORKING_REACTION)
        if not matterbot_core.working_reaction(setting):
            return
        loop = asyncio.get_running_loop()
        # Not awaited: the driver blocks, and the answer must not wait for the reaction.
        loop.run_in_executor(None, matterbot_core.acknowledge, self.mmDriver, self.my_id, post.get('id'), setting, log)

    async def handle_post(self, data: dict):
        if 'sender_name' in data:
            username = data['sender_name']
        else:
            # We're currently not handling users editing messages
            return
        post = json.loads(data['post'])
        # Welcome-module hook: system_join_channel posts indicate a user joined
        # a (typically public) channel. Defer to the welcome module and short-
        # circuit — system posts have empty `message` and would otherwise drop
        # through the command-dispatch loop harmlessly, but explicit early
        # return is cheaper and clearer.
        if post.get('type') == 'system_join_channel':
            try:
                from welcome.welcome import on_join as _welcome_on_join
                loop = asyncio.get_running_loop()
                loop.run_in_executor(
                    self._runner.executor,
                    _welcome_on_join,
                    self.mmDriver, self.my_id,
                    post.get('user_id'), post.get('channel_id'),
                )
            except ImportError:
                pass
            except Exception:
                log.exception("welcome.on_join hook failed (system_join_channel)")
            return
        # The post that says who added the bot. Also seen via `user_added` in
        # handle_message; SetupStore.start() makes the second one a no-op.
        if post.get('type') == 'system_add_to_channel' and options.Matterbot.get('setup_on_join', False):
            props = post.get('props') or {}
            if props.get('addedUserId') == self.my_id:
                await self.setup_joined(post.get('channel_id'), adder=props.get('userId'))
        userid = post['user_id']
        chanid = post['channel_id']
        chaninfo = self.chanid_to_chaninfo(chanid)
        channame = chaninfo['name']
        rootid = post['root_id'] if len(post['root_id']) else post['id']
        # In a direct message, an answer to a setup that is under way.
        if (chaninfo.get('type') == 'D' and userid != self.my_id
                and matterbot_setup.is_answer(post.get('message'), self._command_words())
                and await self.setup_answer(userid, chanid, post['message'])):
            return
        messagelines = post['message'].splitlines()
        # We're probably handling a regular message; make sure to check we're allowed to respond our own messages too (see config file)
        # Additionally, check if we're not self-triggering on the display of the bind map
        if options.Matterbot['recursion'] or userid != self.my_id:
            # Watch-module hook: scan the post against active keyword watches
            # and DM matched watchers. Fire-and-forget on the command pool so
            # we don't stall the event loop or command dispatch below.
            # ImportError = watch module not in this deployment; silently skip.
            try:
                from watch.command import scan_message as _watch_scan
                loop = asyncio.get_running_loop()
                loop.run_in_executor(
                    self._runner.executor,
                    _watch_scan,
                    self.mmDriver, self.my_id,
                    userid, chanid, channame, username,
                    post.get('message') or '',
                )
            except ImportError:
                pass
            except Exception:
                log.exception("watch.scan_message hook failed")
            messages = list()
            for mline in messagelines:
                addparams = False
                message = mline.split()
                for idx,word in enumerate(message):
                    if ((word.lower() in self.binds) \
                        and (message[idx-1] not in options.Matterbot['helpcmds'] and message[idx-1] not in options.Matterbot['mapcmds'] \
                        and message[idx-1] not in options.Matterbot['feedcmds'] ) \
                        or (word in options.Matterbot['helpcmds']) \
                        or ((word in options.Matterbot['mapcmds']) and (message[idx-1] not in options.Matterbot['helpcmds'] )) \
                        or ((word in options.Matterbot['feedcmds']) and (message[idx-1] not in options.Matterbot['helpcmds'] )) \
                        or (idx == 0 and word.lower() in MCP_COMMANDS)
                        or (idx == 0 and word.lower() in matterbot_seen.COMMANDS)
                        or (idx == 0 and word.lower() in matterbot_setup.COMMANDS)  ):
                        messages.append({'command':word.lower(),'parameters':[]})
                        addparams = True
                    elif addparams:
                        messages[-1]['parameters'].append(word)
            log.debug(f"Messages: {messages}")
            for messagedict in messages:
                command = messagedict['command']
                params = messagedict['parameters']
                if command in options.Matterbot['helpcmds']:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.help_message(userid, params, chaninfo, rootid)
                elif command in options.Matterbot['mapcmds']:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.bind_message(userid, post, params, chaninfo, rootid)
                elif command in options.Matterbot['feedcmds']:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.feed_message(userid, post, params, chaninfo, rootid)
                elif command in MCP_COMMANDS:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.mcp_message(userid, params, chaninfo, rootid)
                elif command in matterbot_seen.COMMANDS:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.seen_message(userid, params, chaninfo, rootid)
                elif command in matterbot_setup.COMMANDS:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    await self.setup_message(userid, chaninfo, rootid)
                elif self.ai and command == self.ai.bind:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    # The AI reads the thread itself; params are not enough (it needs
                    # the analyst's prose, not a word list). Bounded by the per-user
                    # semaphore like any other command.
                    await self.acknowledge(post)
                    async with self._semaphore_for(userid):
                        if self._ai_mcp:
                            # No-op unless the tool list is due for a fresh look.
                            await self._ai_mcp.refresh()
                        await self.ai.handle(
                            userid=userid, username=username, chanid=chanid,
                            channame=channame, chaninfo=chaninfo, rootid=rootid,
                            post_id=post['id'], message=post['message'],
                        )
                else:
                    await self.log_message(userid, command, params, chaninfo, rootid)
                    if not any(_ in post['message'] for _ in ('| **YES** |', '| **NO** |', 'I know about `!help')):
                        # Bindings like @ioc subscribe many modules to a single command.
                        # Collect them up front, then fan out concurrently via gather
                        # so the slowest module sets the wall-clock floor, not the sum.
                        bound = []
                        for module in self.commands:
                            if command in self.commands[module]['binds']:
                                if self.isallowed_module(userid, module, chaninfo):
                                    if module not in bound:
                                        bound.append(module)
                        # Route by indicator type. A shared bind like @ioc reaches
                        # domain-only, hash-only and IP-only modules alike; calling
                        # a module with an input it cannot handle makes it answer
                        # with an error in the channel. Classify the argument once
                        # and only run modules that declare they accept that type.
                        # Modules that declare nothing accept anything (free-text
                        # commands, or not-yet-annotated), so this only ever narrows
                        # an @ioc-style fanout, never a plain command.
                        from commands import cmdutils
                        value = indicator_type = None
                        if params:
                            value, indicator_type = cmdutils.classify(params[0])
                            modules_to_run = [m for m in bound
                                              if cmdutils.accepts(self.commands[m], indicator_type)]
                            if bound and not modules_to_run:
                                # Something was bound to this command, but nothing
                                # accepts what the user typed. Say so once, instead
                                # of staying silent or letting N modules each error.
                                if indicator_type is None:
                                    text = matterbot_core.unclassified_reply(params[0], command, cmdutils.TYPES_HUMAN)
                                else:
                                    text = (f"No `{command}` module is configured to look up "
                                            f"{indicator_type} indicators.")
                                await self.send_message(chanid, text, rootid)
                        else:
                            # No argument to classify: preserve prior behaviour
                            # (each module handles its own empty-input case).
                            modules_to_run = bound
                        if modules_to_run:
                            files = []
                            if 'metadata' in post:
                                if 'files' in post['metadata']:
                                    if len(post['metadata']['files']):
                                        files = post['metadata']['files']

                            async def _run_module(module):
                                try:
                                    async with asyncio.timeout(self._runner.timeout):
                                        # A module that declares its types gets the value classify() cleaned.
                                        return await self.call_module(module, command, channame, rootid, username,
                                                                      cmdutils.params_for(self.commands[module], params), files, self.mmDriver)
                                except asyncio.TimeoutError:
                                    self._runner.recycle()
                                    log.warning(
                                        f"Command timed out: module={module} command={command} "
                                        f"user={username} channel={channame}"
                                    )
                                    text = f"Error: the command to the {module} module timed out while processing/waiting for a response."
                                    await self.send_message(chanid, text, rootid)
                                    return 'timeout'

                            # Per-user fairness gate is acquired ONCE per command
                            # invocation, not per subscribed module — otherwise an
                            # @ioc-style fanout to N modules would serialize behind
                            # user_concurrency=2 and lose most of the gather win.
                            await self.acknowledge(post)
                            async with self._semaphore_for(userid):
                                outcomes = await asyncio.gather(*(_run_module(m) for m in modules_to_run))
                            if self._seen and indicator_type:
                                # One record for the whole command, whatever came back.
                                await asyncio.get_running_loop().run_in_executor(None, functools.partial(
                                    self._seen.record, value, indicator_type, command, 'command',
                                    dict(zip(modules_to_run, outcomes)), channel=chanid, post=post['id'],
                                    user=userid, name=username))

if __name__ == '__main__' :
    '''
    Interactive run from the command-line
    '''
    parser = configargparse.ArgParser(
        config_file_parser_class=configargparse.YAMLConfigFileParser,
        description='Matterbot loads modules and sends their output to Mattermost.',
        default_config_files=['config.yaml'])
    parser.add('--Matterbot', type=str, help='MatterBot configuration, as a dictionary (see YAML config)')
    parser.add('--Modules', type=str, help='Modules configuration, as a dictionary (see YAML config)')
    parser.add('--AI', type=str, default=None, help='Optional AI analyst configuration, as a dictionary (see YAML config)')
    parser.add('--MCP', type=str, default=None, help='Optional MCP server configuration, as a dictionary (see YAML config)')
    parser.add('--debug', default=False, action='store_true', help='Enable debug mode and log to foreground')
    options, unknown = parser.parse_known_args()
    options.Matterbot = ast.literal_eval(options.Matterbot)
    options.Modules = ast.literal_eval(options.Modules)
    # An existing config.yaml with no AI: block must keep working, so a missing
    # section means "AI off", not a crash.
    options.AI = ast.literal_eval(options.AI) if options.AI else {}
    options.MCP = ast.literal_eval(options.MCP) if options.MCP else {}
    if not options.debug:
        logging.basicConfig(level=logging.INFO, filename=options.Matterbot['logfile'], format='%(levelname)s - %(name)s - %(asctime)s - %(message)s')
    else:
        logging.basicConfig(level=logging.DEBUG,format='%(levelname)s - %(name)s - %(asctime)s - %(message)s')
    log = logging.getLogger('MatterBot')
    log.info('Starting MatterBot')
    mm = MattermostManager()
    mm.run_forever()