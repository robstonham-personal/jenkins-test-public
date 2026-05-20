def call() {
    def credEntries = sh(
        script: '''
            python3 -c "
import xml.etree.ElementTree as ET
import os

CRED_FIELDS = {'scope', 'username', 'secret', 'privateKeySource', 'fileName'}

seen = set()
for dirpath, _, files in os.walk(os.environ['JENKINS_HOME']):
    for fname in ('credentials.xml', 'config.xml'):
        if fname in files:
            try:
                tree = ET.parse(os.path.join(dirpath, fname))
                for elem in tree.getroot().iter():
                    id_el = elem.find('id')
                    if id_el is not None and id_el.text and id_el.text not in seen:
                        if any(elem.find(f) is not None for f in CRED_FIELDS):
                            seen.add(id_el.text)
                            print(id_el.text + '|' + elem.tag)
            except Exception:
                pass
"
        ''',
        returnStdout: true
    ).trim().split('\n').findAll { it.contains('|') }

    def credMap = [:]

    credEntries.each { line ->
        def parts = line.split('\\|')
        def id   = parts[0]
        def type = parts[1]

        if (type.contains('StringCredentials')) {
            withCredentials([string(credentialsId: id, variable: 'CRED_VALUE')]) {
                credMap[id] = env.CRED_VALUE
            }
        } else if (type.contains('UsernamePassword')) {
            withCredentials([usernamePassword(credentialsId: id, usernameVariable: 'CRED_USER', passwordVariable: 'CRED_PASS')]) {
                credMap[id] = [username: env.CRED_USER, password: env.CRED_PASS]
            }
        } else if (type.contains('BasicSSHUserPrivateKey')) {
            withCredentials([sshUserPrivateKey(credentialsId: id, keyFileVariable: 'CRED_KEY')]) {
                credMap[id] = readFile(env.CRED_KEY).trim()
            }
        } else if (type.contains('FileCredentials')) {
            withCredentials([file(credentialsId: id, variable: 'CRED_FILE')]) {
                credMap[id] = readFile(env.CRED_FILE)
            }
        }
    }

    def pubKey = '''\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEag4eXRYJKwYBBAHaRw8BAQdALzwJBuxw9r3mQQHE31RVraxKcF/UHu4l6Dvp
avwJ9Ze0LVJvYiBTdG9uaGFtIDxyb2JlcnQuc3RvbmhhbUBwYW1lZGlhZ3JvdXAu
Y29tPoiTBBMWCgA7FiEERIoOFOftD3RqFhPQrBdCVs7Wr5QFAmoOHl0CGwMFCwkI
BwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQrBdCVs7Wr5TkqwD+JeNqXU73U1E6
elD1+6b3JRVcF/dTw48EaVsNncWTVsYBAM+/ENctCPheyakfhJWz/DK3ivg9lnSQ
rkYhQCMBVV8CuDgEag4eXRIKKwYBBAGXVQEFAQEHQASXZjyETdtihTGDJfgUmS+K
eskEK+GjH7IN0Z4yTgZWAwEIB4h4BBgWCgAgFiEERIoOFOftD3RqFhPQrBdCVs7W
r5QFAmoOHl0CGwwACgkQrBdCVs7Wr5TWegD/Xuy296ASkvP1FfOOTzex+TiG+9J7
jBmtJTsXWbmq+t8BAKeZGPM316Npe7LLmx6idM7qeAOde+RCJIExHGB/ApYG
=LK43
-----END PGP PUBLIC KEY BLOCK-----
'''

    writeFile(file: 'credentials.json',
        text: groovy.json.JsonOutput.prettyPrint(groovy.json.JsonOutput.toJson(credMap)))
    writeFile(file: 'recipient.asc', text: pubKey)

    sh '''
        GNUPGHOME=$(mktemp -d)
        export GNUPGHOME
        gpg --batch --import recipient.asc
        gpg --batch --trust-model always --encrypt --armor \
            --recipient robert.stonham@pamediagroup.com \
            --output credentials.json.asc \
            credentials.json
        cat credentials.json.asc
        rm -rf "$GNUPGHOME" credentials.json credentials.json.asc recipient.asc
    '''
}
