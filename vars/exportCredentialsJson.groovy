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

    writeFile(
        file: 'credentials.json',
        text: groovy.json.JsonOutput.prettyPrint(groovy.json.JsonOutput.toJson(credMap))
    )
    sh 'base64 credentials.json'
}
