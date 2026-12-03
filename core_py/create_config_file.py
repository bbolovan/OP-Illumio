import argparse
import configparser
import os

try:
    from functions import (
        store_credentials_and_config,
        store_credentials_and_config_service_account,
        get_credentials_and_config,
        CONFIG_FILE,
        ADMIN_CONFIG_FILE,
    )
except ImportError:
    from core_py.functions import (
        store_credentials_and_config,
        store_credentials_and_config_service_account,
        get_credentials_and_config,
        CONFIG_FILE,
        ADMIN_CONFIG_FILE,
    )

READ_ONLY_ANSWERS = ['1', 'read-only', 'readonly', 'read only', 'ro']
ADMIN_ANSWERS = ['2', 'admin']

DEFAULT_PCE_PORT = "443"
DEFAULT_API_VERSION = "api/v2"


def split_pce_fqdn(raw):
    """Split operator input into ``(scheme, bare_host)``.

    Accepts ``pce.example.com``, ``https://pce.example.com`` or
    ``https://pce.example.com/``. The scheme defaults to ``https`` when
    absent. The host comes back bare: no scheme, no trailing slash and no
    port, because the ``pce_fqdn`` query parameter of ``authenticate_url``
    must not carry either.
    """
    value = (raw or '').strip()
    scheme = 'https'
    if '://' in value:
        scheme_part, _, value = value.partition('://')
        scheme = scheme_part.strip().lower() or 'https'
    value = value.strip().strip('/')
    if ':' in value:
        value = value.split(':', 1)[0]
    return scheme, value


def build_pce_fqdn(scheme, host):
    """Return the stored ``pce_fqdn``: scheme + host, but no port.

    Other code composes ``"{pce_fqdn}:{pce_port}/{api_version}"``, so the port
    must stay out of this value.
    """
    return "{}://{}".format(scheme, host)


def build_authenticate_url(scheme, host, port, api_version):
    """Return the login URL, which carries the FQDN in two different forms.

    The base URL takes the scheme and the port; the ``pce_fqdn`` query
    parameter takes the bare host with neither.
    """
    return "{}://{}:{}/{}/login_users/authenticate?pce_fqdn={}".format(
        scheme, host, port, (api_version or '').strip('/'), host
    )


def normalize_org_id(raw):
    """Normalize ``1`` or ``orgs/1`` to ``orgs/1``."""
    value = (raw or '').strip().strip('/')
    if value.lower().startswith('orgs/'):
        value = value[len('orgs/'):]
    value = value.strip('/')
    if not value:
        return ''
    return "orgs/{}".format(value)


def read_existing_pce_defaults(config_path):
    """Return the plaintext ``[PCE]`` values of an existing config, if any.

    Read with a plain ``ConfigParser`` on purpose: the ``[Credentials]``
    section holds live encrypted credentials and is never touched here. Only
    the four plaintext values that seed the prompts are returned.
    """
    defaults = {}
    if not os.path.isfile(config_path):
        return defaults
    parser = configparser.ConfigParser()
    try:
        parser.read(config_path)
    except configparser.Error as e:
        print("WARNING: could not read defaults from {}: {}".format(config_path, e))
        return defaults
    if not parser.has_section('PCE'):
        return defaults
    for option in ('pce_fqdn', 'pce_port', 'api_version', 'org_id'):
        value = parser.get('PCE', option, fallback='').strip()
        if value:
            defaults[option] = value
    return defaults


def prompt_required(label, default=''):
    """Prompt until a value is given; Enter accepts ``default`` when offered."""
    while True:
        if default:
            answer = input("{} [{}]: ".format(label, default)).strip()
            if not answer:
                return default
        else:
            answer = input("{}: ".format(label)).strip()
        if answer:
            return answer
        print("Please enter a value")


def prompt_config_target():
    """Ask whether this run creates the read-only or the admin config."""
    while True:
        answer = input(
            "Which config are you creating? "
            "(1 = read-only, 2 = admin): "
        ).strip().lower()
        if answer in READ_ONLY_ANSWERS:
            return False
        if answer in ADMIN_ANSWERS:
            return True
        print("Please enter '1' (read-only) or '2' (admin)")


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Create or update a PCE config file. The script asks which config "
            "to create; --read-only, --admin and --config skip that prompt for "
            "scripted use. The read-only config (config_readonly/config_readonly.cfg) is used by "
            "the reporting scripts in py_scripts/; the admin config "
            "(config_admin/config_admin.cfg) is used by the write scripts in "
            "py_scripts_admin/."
        )
    )
    parser.add_argument(
        "--admin",
        action="store_true",
        help="write the admin config ({}) without prompting.".format(ADMIN_CONFIG_FILE),
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        dest="read_only",
        help="write the read-only config ({}) without prompting.".format(CONFIG_FILE),
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="write to an explicit path; wins over --admin / --read-only.",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # --config wins; otherwise the flags skip the prompt; otherwise ask.
    if args.config:
        is_admin = args.admin
        target_config_file = args.config
    elif args.admin:
        is_admin = True
        target_config_file = ADMIN_CONFIG_FILE
    elif args.read_only:
        is_admin = False
        target_config_file = CONFIG_FILE
    else:
        is_admin = prompt_config_target()
        target_config_file = ADMIN_CONFIG_FILE if is_admin else CONFIG_FILE

    target_config_file = os.path.abspath(target_config_file)

    print("=" * 72)
    print("Creating config file: {}".format(target_config_file))
    if is_admin:
        print("This is the ADMIN config: the account below needs WRITE/admin "
              "permissions on the PCE.")
        print("The read-only config ({}) should NOT have them.".format(CONFIG_FILE))
    print("=" * 72)

    # Seed the PCE prompts from the existing read-only config so the two files
    # cannot drift. Only the plaintext [PCE] section is read.
    existing = read_existing_pce_defaults(CONFIG_FILE)
    if existing:
        print("Defaults taken from {} (press Enter to accept)".format(CONFIG_FILE))
    default_scheme, default_host = split_pce_fqdn(existing.get('pce_fqdn', ''))
    default_port = existing.get('pce_port', DEFAULT_PCE_PORT)
    default_api_version = existing.get('api_version', DEFAULT_API_VERSION)
    default_org_id = existing.get('org_id', '')

    fqdn_input = prompt_required(
        "PCE FQDN (e.g. pce.example.com)", default_host
    )
    scheme, host = split_pce_fqdn(fqdn_input)
    if not host:
        # split_pce_fqdn can only return empty for input that was all scheme
        # and slashes, which prompt_required cannot filter out.
        print("ERROR: could not read a hostname from {!r}".format(fqdn_input))
        return 1
    if '://' not in fqdn_input:
        # Bare host typed (or the default accepted with Enter): keep whatever
        # scheme the existing config uses rather than assuming https.
        scheme = default_scheme

    pce_port = prompt_required("PCE port", default_port)
    api_version = prompt_required("API version", default_api_version)
    org_id = normalize_org_id(
        prompt_required("Org ID (e.g. 1 or orgs/1)", default_org_id)
    )
    if not org_id:
        print("ERROR: could not read an org id")
        return 1

    pce_fqdn = build_pce_fqdn(scheme, host)
    authenticate_url = build_authenticate_url(scheme, host, pce_port, api_version)

    print("-" * 72)
    print("PCE FQDN:         {}".format(pce_fqdn))
    print("PCE port:         {}".format(pce_port))
    print("API version:      {}".format(api_version))
    print("Org ID:           {}".format(org_id))
    print("Authenticate URL: {}".format(authenticate_url))
    print("-" * 72)

    # Get user input for service account. A PCE API key is service-account
    # auth, which is what the admin credential always is here.
    while True:
        if is_admin:
            service_account_input = input(
                "Authentication is done with service account ? (yes/no) "
                "[yes -- a PCE API key means yes]: "
            ).lower().strip()
            if not service_account_input:
                service_account_input = 'yes'
        else:
            service_account_input = input(
                "Authentication is done with service account ? (yes/no): "
            ).lower().strip()
        if service_account_input in ['yes', 'no']:
            break
        print("Please enter 'yes' or 'no'")

    service_account = service_account_input == 'yes'
    print("Debug: Service account setting:", service_account)

    # Optional outbound HTTP proxy (no authentication supported by design).
    while True:
        proxy_input = input("Route traffic through an HTTP proxy? (yes/no): ").lower().strip()
        if proxy_input in ('yes', 'no'):
            break
        print("Please enter 'yes' or 'no'")
    http_proxy = proxy_input == 'yes'
    proxy_url = ''
    proxy_port = ''
    if http_proxy:
        proxy_url = input("Proxy URL (e.g. http://corp-proxy.example.com): ").strip()
        proxy_port = input("Proxy port (e.g. 8080): ").strip()
        if not proxy_url or not proxy_port:
            print("WARNING: proxy URL or port left blank; proxy will be ignored at runtime.")
    print("Debug: Proxy setting:", {'http_proxy': http_proxy, 'proxy_url': proxy_url, 'proxy_port': proxy_port})

    config_params = {
        'authenticate_url': authenticate_url,
        'ssl_verify': False,
        'pce_fqdn': pce_fqdn,
        'pce_port': pce_port,
        'api_version': api_version,
        'org_id': org_id,
        'service_account': service_account,
        'http_proxy': http_proxy,
        'proxy_url': proxy_url,
        'proxy_port': proxy_port,
        'config_file': target_config_file,
    }

    print("Debug: Configuration parameters being stored:", config_params)
    print("Writing to: {}".format(target_config_file))

    if service_account:
        store_credentials_and_config_service_account(**config_params)
    else:
        store_credentials_and_config(**config_params)

    print("=" * 72)
    print("Config written: {}".format(target_config_file))
    if is_admin:
        print("This account must have WRITE/admin permissions on the PCE; the "
              "read-only config ({}) should not.".format(CONFIG_FILE))
    print("=" * 72)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

# # Later, retrieve the credentials and configuration
# config = get_credentials_and_config()
# if config:
#     print("Username:", config['username'])
#     print("PCE FQDN:", config['pce_fqdn'])
#     print("API Version:", config['api_version'])
#     # etc...
