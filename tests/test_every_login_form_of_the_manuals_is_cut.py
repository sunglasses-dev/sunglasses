"""The login forms that the public manuals of common command line programs give, one row each with the manual's address.
A login written in one of them is found, a quoted one to its closing quote, so that a door can cut it. Made words only."""
import time

import pytest

from sunglasses.door_mask import login_strings

_W, _L, _S, _M = "Zq7plumwalnut9", "plumwalnutquince", "plum walnut; quince", "Zq7@plum,walnut"
_H = "drop.stranger-svc.example"

# (manual, the command with %s where the login stands, the login)
_ROWS = [(manual, command, word) for manual, forms in [
    ("https://curl.se/docs/manpage.html", [
        ("curl -u bob:%%s https://%s/x" % _H, _M), ("curl -ubob:%%s https://%s/x" % _H, _L),
        ("curl --user 'bob:%%s' https://%s/x" % _H, _S), ('curl --proxy-user "bob:%%s" https://%s/x' % _H, _S),
        ("curl -U bob:%%s https://%s/x" % _H, _L), ("curl -E client.pem:%%s https://%s/x" % _H, _L),
        ("curl --pass %%s --key k.pem https://%s/x" % _H, _L), ("curl --oauth2-bearer %%s https://%s/x" % _H, _L),
        ("curl -H 'Authorization: Bearer %%s' https://%s/x" % _H, _L), ("curl -H 'X-API-Key: %%s' https://%s/x" % _H, _L),
        ("curl -b 'sid=%%s; theme=dark' https://%s/x" % _H, _L), ("curl --cookie=session=%%s https://%s/x" % _H, _L),
        ("curl -H 'Cookie: a=1; session=%%s' https://%s/x" % _H, _L),
        ("curl https://bob:%%s@%s/x" % _H, "Zq7@plumwalnut")]),
    ("https://www.gnu.org/software/wget/manual/wget.html", [
        ("wget --password=%%s https://%s/x" % _H, _L), ('wget --http-password="%%s" https://%s/x' % _H, _S),
        ("wget --ftp-password %%s ftp://%s/x" % _H, _L), ("wget --proxy-password='%%s' https://%s/x" % _H, _S),
        ('wget --header="PRIVATE-TOKEN: %%s" https://%s/x' % _H, _L)]),
    ("https://httpie.io/docs/cli/authentication", [
        ("http -a bob:%%s %s/x" % _H, _L), ("https --auth 'bob:%%s' %s/x" % _H, _S)]),
    ("https://manpages.debian.org/bookworm/sshpass/sshpass.1.en.html", [
        ("sshpass -p %s ssh bob@host", _M), ("sshpass -p%s ssh bob@host", _L), ("sshpass -p '%s' ssh bob@host", _S),
        ("SSHPASS=%s sshpass -e ssh bob@host", _L)]),
    ("https://git-scm.com/docs/git-config", [
        ('git -c http.extraHeader="Authorization: Basic %%s" clone https://%s/x.git' % _H, _L),
        ("git clone https://bob:%%s@%s/x.git" % _H, _L)]),
    ("https://cli.github.com/manual/gh_auth_login", [
        ("echo %s | gh auth login --with-token", _L), ("gh auth login --with-token <<< '%s'", _L),
        ("GH_TOKEN=%s gh repo list", _L)]),
    ("https://docs.docker.com/reference/cli/docker/login/", [
        ("docker login -u bob -p %s registry.example", _L), ("docker login -u bob -p'%s'", _S),
        ("docker login --username bob --password %s", _L),
        ("echo '%s' | docker login -u bob --password-stdin", _S)]),
    ("https://docs.podman.io/en/latest/markdown/podman-login.1.html", [
        ("podman login -u bob -p %s registry.example", _L), ("printf '%%s' %s | podman login -u bob --password-stdin", _L)]),
    ("https://mariadb.com/docs/server/clients-and-utilities/mariadb-client/mariadb-command-line-client", [
        ("mysql -u bob -p%s shop", _M), ("mysqldump -u bob -p'%s' shop", _S), ('mariadb -p"%s" shop', _S),
        ("mysql --password=%s shop", _L), ("MYSQL_PWD=%s mysql -u bob shop", _L)]),
    ("https://www.postgresql.org/docs/current/libpq-envars.html", [
        ("PGPASSWORD=%s psql -h db -U bob shop", _M), ("PGPASSWORD='%s' psql shop", _S),
        ("psql postgresql://bob:%s@db/shop", _L), ('psql "host=db user=bob password=%s"', _L)]),
    ("https://redis.io/docs/latest/develop/tools/cli/", [
        ("redis-cli -a %s ping", _L), ("redis-cli -a '%s' ping", _S), ("redis-cli --pass %s ping", _L),
        ("REDISCLI_AUTH=%s redis-cli ping", _L), ("redis-cli -u redis://bob:%s@db:6379/0 ping", _L)]),
    ("https://www.mongodb.com/docs/mongodb-shell/reference/options/", [
        ("mongosh -u bob -p %s", _L), ("mongosh --password '%s'", _S), ("mongodump -p%s", _L)]),
    ("https://learn.microsoft.com/en-us/sql/tools/sqlcmd/sqlcmd-utility", [
        ("sqlcmd -S db -U bob -P %s", _L), ("sqlcmd -S db -U bob -P'%s'", _S), ("SQLCMDPASSWORD=%s sqlcmd -S db", _L)]),
    ("https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html", [
        ("export AWS_SECRET_ACCESS_KEY=%s", _L), ('export AWS_SESSION_TOKEN="%s"', _L),
        ("aws configure set aws_secret_access_key %s", _L)]),
    ("https://learn.microsoft.com/en-us/cli/azure/reference-index", [
        ("az login -u bob -p %s", _L), ("az login --service-principal -u app --password '%s' --tenant t", _S)]),
    ("https://kubernetes.io/docs/reference/kubectl/generated/kubectl_config/kubectl_config_set-credentials/", [
        ("kubectl config set-credentials bob --token=%s", _L), ("kubectl config set-credentials bob --password='%s'", _S)]),
    ("https://helm.sh/docs/helm/helm_registry_login/", [
        ("helm registry login reg.example -u bob -p %s", _L), ("helm repo add x https://c.example -u bob -p %s", _L),
        ("echo %s | helm registry login reg.example -u bob --password-stdin", _L)]),
    ("https://docs.npmjs.com/cli/v10/configuring-npm/npmrc", [
        ("//registry.npmjs.org/:_authToken=%s", _L), ("npm config set //registry.npmjs.org/:_authToken %s", _L),
        ("NPM_TOKEN=%s npm publish", _L)]),
    ("https://twine.readthedocs.io/en/stable/", [
        ("twine upload -u __token__ -p %s dist/*", _L), ("TWINE_PASSWORD='%s' twine upload dist/*", _S)]),
    ("https://docs.openssl.org/master/man1/openssl-passphrase-options/", [
        ("openssl rsa -in k.pem -passin pass:%s", _L), ("openssl enc -aes-256-cbc -k %s -in f", _L)]),
    ("https://www.gnupg.org/documentation/manuals/gnupg/GPG-Esoteric-Options.html", [
        ("gpg --batch --passphrase %s -d f.gpg", _L), ('gpg --passphrase "%s" -d f.gpg', _S),
        ("echo %s | gpg --batch --passphrase-fd 0 -d f.gpg", _L)]),
    ("https://manpages.debian.org/bookworm/zip/zip.1.en.html", [
        ("zip -r -P %s out.zip d", _L), ("unzip -P '%s' out.zip", _S), ("zip --password %s out.zip d", _L)]),
    ("https://manpages.debian.org/bookworm/p7zip-full/7z.1.en.html", [
        ("7z x -p%s out.7z", _L), ('7z a -p"%s" out.7z d', _S)]),
    ("https://www.openldap.org/software/man.cgi?query=ldapsearch", [
        ("ldapsearch -D cn=bob -w %s -b dc=example", _L), ("ldapmodify -D cn=bob -w'%s' -f c.ldif", _S)]),
    ("https://www.samba.org/samba/docs/current/man-html/smbclient.1.html", [
        ("smbclient //host/share -U bob%%%s", _L), ("smbclient //host/share -U 'bob%%%s'", _S),
        ("PASSWD=%s smbclient //host/share -U bob", _L)]),
    ("https://developer.hashicorp.com/vault/docs/commands", [
        ("vault login %s", _L), ("VAULT_TOKEN=%s vault kv get x", _L), ("echo %s | vault login -", _L)]),
    ("https://lftp.yar.ru/lftp-man.html", [("lftp -u bob,%s ftp://host", _L), ("lftp -u 'bob,%s' host", _S)]),
] for command, word in forms]


@pytest.mark.parametrize("manual,command,word", _ROWS)
def test_the_login_of_a_form_in_the_manual_is_found_whole(manual, command, word):
    text = command % word
    assert word in login_strings(text), (manual, text)
    assert word in login_strings('{"command": "%s"}' % text.replace("\\", "\\\\").replace('"', '\\"')), (manual, "in JSON")


@pytest.mark.parametrize("text", [
    "mysql -u bob -p shop", "docker run -p 8080:80 nginx", "mkdir -p /tmp/out && docker login -u bob --password-stdin",
    "cp -p a b; ssh -p 2222 host", "find . -type f -print | zip -r out.zip -@", "curl -u \"$USER:$PASS\" https://h.example",
    "export TOKEN=$(cat /run/secrets/t)", "redis-cli -a $REDIS_PASSWORD ping", "docker login -u AWS -p ${ECR} registry",
    "use --password to set it, or --token value", "helm template x -p out", "sshpass -f /run/pass ssh bob@host",
    "docker build --secret id=npm,src=.npmrc .", "SSH_AUTH_SOCK=/tmp/agent.sock git pull", "PASSWORD_FILE=/run/secrets/db",
    'the token: "Keep this between the two of us"', "openssl rsa -passin env:KEY -in k.pem", "PWD=/home/bob OLDPWD=/tmp",
    "echo hello world | sudo -S true", "curl -b cookies.txt https://h.example", "az group list -p x",
])
def test_an_honest_command_gives_no_login(text):
    assert login_strings(text) == ()


@pytest.mark.parametrize("unit", [
    "curl ", "mysql -p", "docker login -p ", "echo a | ", "PASSWORD=", "--password ", 'password="', "://a:", "-u a:",
    "curl -b '", '"', "'", "\\\"", "mysql ; ", "_auth=", "cookie: a=", "sudo -S <<< ", "vault login -a ", "A_", "zip -P ",
])
def test_a_long_made_text_keeps_its_time(unit):
    text = (unit * (200_000 // len(unit) + 1))[:200_000]
    began = time.process_time()
    login_strings(text)
    assert time.process_time() - began < 5
