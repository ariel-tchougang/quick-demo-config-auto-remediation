# 🚪 La porte qui se referme toute seule : AWS Config et la remédiation automatique

[English version](README.md)

- **Durée :** 5 minutes (version courte, acte 2 préparé avant le cours) ou 7 à 8 minutes (tout en
  direct), plus un bonus « expert » facultatif de 3 minutes.
- **Le message :** *détecter vite, c'est le travail d'un robot ; prouver la conformité dans le temps,
  c'est celui d'AWS Config.* Un security group ouvert au monde se referme tout seul, deux fois : en
  quelques secondes (EventBridge + Lambda), puis en quelques minutes (une règle gérée AWS Config avec
  une remédiation SSM automatique). La chronologie de la ressource dans Config garde la preuve : qui
  a ouvert la porte, quand, et qui l'a refermée.
- **Format :** 50/50. Un script déploie tout avant le cours (et vérifie d'abord le compte). En direct,
  vous n'utilisez que les consoles : EC2 (ouvrir la porte), EventBridge (éteindre le robot rapide),
  AWS Config (verdict, remédiation, chronologie).
- **Cours :** AWS Security Essentials (module 2, diapos 21-22, AWS Config ; juste après le Lab 2, où
  l'on corrige à la main des security groups trop ouverts), et tout cours qui montre AWS Config, la
  conformité ou la remédiation automatique (Cloud Practitioner, Technical Essentials, CloudOps,
  Security Engineering).
- **Public :** débutant (l'histoire et trois consoles, aucun code à l'écran). Le bonus « expert »
  montre l'événement CloudTrail, le runbook et l'élément de configuration, pour un public technique.
- **Coût :** quelques centimes. Rien ne tourne à l'heure : pas d'instance, un security group seul est
  gratuit.

## L'histoire

Example Corp, lundi, 2 h du matin. Un serveur de back-office fait des siennes. Un ingénieur pressé
ouvre SSH (port 22) **à tout Internet**, « juste cinq minutes ». Au Lab 2, vous avez refermé ce genre
de porte à la main. Ici, personne n'a besoin de le faire :

1. **Acte 1, le robot rapide.** Vous ajoutez la règle `SSH, 0.0.0.0/0` dans la console EC2. Quelques
   secondes plus tard, la règle a disparu, et un e-mail dit « *[fast robot] Door closed on sg-...,
   9 s after it was opened* », avec qui l'a ouverte et d'où.
2. **Acte 2, le robot de conformité.** « Et si le robot est en panne, ou n'a jamais été déployé ? »
   Vous éteignez le robot rapide et rouvrez la porte. AWS Config marque le security group
   **NON_COMPLIANT** (règle gérée `restricted-ssh`), puis sa **remédiation automatique** (un runbook
   SSM Automation) retire la règle. Le groupe redevient **COMPLIANT**, sans humain.
3. **Acte 3, la preuve.** La **chronologie de la ressource** (Resource timeline) dans Config montre
   les changements de configuration, les événements CloudTrail (qui a ouvert, qui a refermé) et les
   changements de conformité, dans l'ordre.

> 💬 *« Détecter vite, c'est le travail d'un robot. Prouver à un auditeur, six mois plus tard, que la
> porte était fermée, et depuis quand, c'est le travail d'AWS Config. »*

## Architecture

```
Vous, dans la console EC2 ── AuthorizeSecurityGroupIngress ──> security group « self-closing-door-backoffice »
                                    │                                   (SSH depuis 203.0.113.0/24 seulement)
          ┌─────────────────────────┴───────────────────────────┐
          │ Robot 1 : rapide (secondes)                         │ Robot 2 : conformité (minutes)
          ▼                                                     ▼
 CloudTrail ──> règle EventBridge ──> Lambda             Enregistreur AWS Config (élément de configuration)
 (un trail doit       « fast-robot »    « fast-robot »         │
  journaliser)        ENABLED/DISABLED   │ retire 22/3389      ▼
                                         │ ouverts au monde   Règle Config restricted-ssh
                                         ▼                    (INCOMING_SSH_DISABLED, ce groupe seulement)
                                    SNS « robots » <───────── │ NON_COMPLIANT -> remédiation automatique
                                    (e-mail, facultatif)      ▼
                                         ▲              Runbook SSM Automation
                                         └── EventBridge  AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules
                                            (changement   (retire toute règle entrante depuis 0.0.0.0/0 ou ::/0)
                                             de conformité)
```

- **La porte :** un security group dans un VPC à lui (tous deux gratuits), avec deux règles
  légitimes : SSH depuis `203.0.113.0/24` (une plage de documentation qui joue le VPN du bureau) et
  HTTPS depuis le VPC. Il démarre **COMPLIANT**.
- **Les deux robots n'agissent que sur ce security group.** La règle Config est limitée à son ID, la
  Lambda ignore tous les autres groupes, et les deux rôles IAM ne peuvent retirer que les règles de
  ce groupe. Vos autres security groups ne sont jamais touchés.
- **Le robot rapide** surveille les ports 22 et 3389 (SSH, RDP), en IPv4 et en IPv6, en TCP, en UDP
  et « tout le trafic ». Il relit les règles du groupe plutôt que l'événement : il attrape aussi une
  règle existante passée à `0.0.0.0/0` (`ModifySecurityGroupRules`).
- **Le robot de conformité** est la règle gérée `restricted-ssh` (identifiant `INCOMING_SSH_DISABLED`,
  déclenchée par les changements de configuration et périodiquement) avec une remédiation
  automatique : 3 tentatives en 60 secondes au plus.

### Pourquoi éteindre le robot rapide pour l'acte 2 ?

Si le robot rapide referme la porte en quelques secondes, AWS Config risque de ne jamais enregistrer
l'état ouvert : son élément de configuration peut déjà montrer la porte fermée, et la règle reste
COMPLIANT. AWS ne documente pas comment un changement de quelques secondes est enregistré : vérifiez-le
en répétition (voir la liste). L'acte 2 se joue donc avec le robot rapide **éteint** (un clic sur sa
règle EventBridge), et les deux robots se voient clairement. Dans tous les cas, les événements
CloudTrail de l'acte 1 sont dans la chronologie.

> 💬 *« Le robot rapide peut être plus rapide que l'auditeur. Il reste la trace CloudTrail, et Config
> la rattache à la ressource. »*

## Fichiers

| Fichier | Rôle |
|---|---|
| `template.yaml` | CloudFormation : VPC + security group, le robot rapide (règle EventBridge, Lambda avec son code en ligne, rôle, groupe de journaux), le robot de conformité (règle Config, remédiation, son rôle), topic SNS, resource group. En option : l'enregistreur Config + canal de livraison + bucket, un trail CloudTrail |
| `scripts/deploy.sh`, `.ps1` | Vérifie le compte (enregistreur Config, trail CloudTrail), déploie la stack `self-closing-door`, affiche les liens des consoles |
| `scripts/open-door.sh`, `.ps1` | Ouvre le port 22 (ou 3389) au monde avec votre identité et chronomètre le temps d'ouverture : pour la répétition, et en secours de l'étape console |
| `scripts/robot.sh`, `.ps1` | `on`, `off`, `status` : allume ou éteint le robot rapide (sa règle EventBridge) |
| `scripts/status.sh`, `.ps1` | Les deux robots d'un coup d'œil : règles ouvertes, état du robot, verdict Config, remédiations, enregistreur |
| `scripts/cleanup.sh`, `.ps1` | Arrête l'enregistreur si la stack l'a créé, supprime la stack, vide et supprime le bucket de preuves |
| `tests/` | La Lambda avec de faux clients EC2 et SNS, chaque script en bash et en PowerShell contre un faux AWS CLI, les règles de sécurité du template |

## Avant le cours

### 1. Vérifier le compte (le script de déploiement le fait, voici ce qu'il regarde)

**AWS Config n'autorise qu'un seul enregistreur de configuration géré par le client par compte et par
Région.** Votre compte en a peut-être déjà un (AWS Control Tower, Security Hub, une configuration
précédente). Regardez :

```bash
aws configservice describe-configuration-recorders --region eu-west-1
aws configservice describe-configuration-recorder-status --region eu-west-1
aws cloudtrail describe-trails --region eu-west-1 --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail]'
```

| Ce que le compte a | Ce que fait `deploy` |
|---|---|
| Aucun enregistreur | En crée un qui n'enregistre **que** `AWS::EC2::SecurityGroup` et `AWS::Config::ResourceCompliance` (l'historique de conformité de la chronologie), en continu, + un canal de livraison + un bucket S3. Supprimés avec la stack |
| Un enregistreur qui enregistre les security groups | Le réutilise, **sans jamais le modifier**. Avertit s'il les enregistre une fois par jour (l'acte 2 demande l'enregistrement continu), s'il n'enregistre pas `AWS::Config::ResourceCompliance` (pas d'événements de conformité dans la chronologie), ou s'il est arrêté |
| Un enregistreur qui n'enregistre pas les security groups | S'arrête avec un message : ajoutez le type vous-même (AWS Config > Paramètres) ou changez de Région |
| Un canal de livraison sans enregistreur | S'arrête avec un message (rare : une configuration à moitié supprimée) |

Les enregistreurs liés à un service (Security Hub, CloudWatch...) ne sont pas renvoyés par
`describe-configuration-recorders` sans nom, et ne comptent pas.

**EventBridge ne reçoit les événements CloudTrail que si un trail journalise dans la Région.** Si aucun
trail ne couvre la Région (multi-Région, ou créé dans cette Région) en journalisant, la stack crée un
trail mono-Région des événements de gestion. Un trail d'organisation vu depuis un compte membre n'est
pas toujours lisible : le script le réutilise avec un avertissement. Vérifiez en répétition que le
robot rapide réagit, sinon redéployez avec `--trail create`.

Pour forcer un choix : `--recorder create|reuse`, `--trail create|reuse` (PowerShell : `-Recorder`, `-Trail`).

### 2. Déployer (la veille, ou au moins 30 minutes avant la démo)

Depuis AWS CloudShell ou votre ordinateur (AWS CLI v2) :

```bash
bash scripts/deploy.sh                                       # eu-west-1, profil par défaut
bash scripts/deploy.sh --region eu-west-3 --profile training --email trainer@example.com
```

```powershell
.\scripts\deploy.ps1
.\scripts\deploy.ps1 -Region eu-west-3 -AwsProfile training -Email trainer@example.com
```

- **L'e-mail est facultatif.** Avec, confirmez l'abonnement (un message d'AWS Notifications) avant le
  cours. Sans, le message du robot rapide est dans son groupe de journaux CloudWatch.
- Attendez que la règle Config montre le security group **Compliant** (première évaluation).

### 3. Répéter une fois (cela remplit aussi la chronologie pour l'acte 3)

```bash
bash scripts/open-door.sh          # robot rapide allumé : "Door CLOSED after N s"
bash scripts/robot.sh off
bash scripts/open-door.sh          # robot rapide éteint : AWS Config la referme, quelques minutes
bash scripts/robot.sh on
bash scripts/status.sh
```

Notez les chiffres dans la liste de répétition ci-dessous.

### 4. Version courte seulement (5 minutes) : préparer l'acte 2

Environ **20 minutes avant la démo** : `bash scripts/robot.sh off`, puis ouvrez la porte dans la
console (ou `bash scripts/open-door.sh --watch-minutes 0`), puis `bash scripts/robot.sh on`. Le robot
rapide ne réagit qu'aux nouveaux appels d'API : la porte ouverte reste pour AWS Config, qui la
referme tout seul. En classe, l'acte 2 montre le résultat au lieu de l'attendre.

### 5. Juste avant la démo, ouvrir ces onglets

1. **EC2 > Security groups >** `self-closing-door-backoffice` **> Inbound rules** (lien affiché par le
   script de déploiement).
2. **Amazon EventBridge > Rules >** `self-closing-door-fast-robot`.
3. **Votre boîte mail** (ou le groupe de journaux `/aws/lambda/self-closing-door-fast-robot`, Live tail).
4. **AWS Config > Rules >** `self-closing-door-restricted-ssh`.
5. **AWS Config > Resources >** le security group **> Resource timeline**.

Vérifiez : le robot rapide est **Enabled**, la porte est fermée (`bash scripts/status.sh`).

## La démo, minute par minute

**L'effet recherché :** la porte est ouverte **exprès**, comme cela arrive pour de vrai (un ingénieur
pressé, la console, tout Internet). La salle la voit se refermer sans humain, deux fois, puis découvre
que le compte se souvient de tout.

### Version complète (7 à 8 minutes)

| Min | Étape | Ce que la salle voit |
|---|---|---|
| 0:00 | **La scène.** Onglet 1 : le security group, SSH depuis le bureau seulement. Rappelez le Lab 2 : vous avez fermé ces portes à la main | Une porte propre, conforme |
| 0:30 | **Acte 1 : ouvrir la porte.** Edit inbound rules > Add rule > Type **SSH**, Source **Anywhere-IPv4** > Save rules | `22 / 0.0.0.0/0` dans la liste |
| 0:45 | **Rafraîchir** toutes les 5 secondes (le bouton d'actualisation de la liste) | La règle disparaît, en quelques secondes |
| 1:15 | Onglet 3 : l'e-mail « **[fast robot] Door closed...** » : qui, d'où, combien de secondes | Votre propre identité et votre adresse IP |
| 2:00 | **Acte 2 : « et si le robot est en panne ? »** Onglet 2 : **Disable** sur la règle. Onglet 1 : rouvrez la porte, de la même façon | La porte reste ouverte |
| 2:30 | Onglet 4 : la règle Config. Montrez : règle gérée `restricted-ssh`, déclencheur « changements de configuration », portée (ce groupe seulement), **action de remédiation : automatique**, runbook `AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules` | Pendant que Config travaille |
| 3:30 | Rafraîchir l'onglet 4 | **Noncompliant**, puis l'état de la remédiation : action exécutée |
| 5:00 | Onglet 1 : rafraîchir | La règle ouverte a disparu ; le SSH du bureau et le HTTPS sont toujours là. Onglet 4 : **Compliant** |
| 5:30 | **Acte 3 : la preuve.** Onglet 5, Resource timeline : changements de configuration, **événements CloudTrail** (`AuthorizeSecurityGroupIngress` par vous, `RevokeSecurityGroupIngress` par les rôles des robots), changements de conformité | Qui, quand, et la correction |
| 7:00 | **La fin.** Onglet 2 : **Enable** pour rallumer le robot rapide | |

Les durées de l'acte 2 dépendent d'AWS Config (non documentées, mesurez-les en répétition). Pendant
l'attente, expliquez l'enregistreur, la règle et la remédiation (le schéma ci-dessus, ou les diapos
21-22).

### Version courte (5 minutes, acte 2 préparé)

| Min | Étape |
|---|---|
| 0:00 | La scène (comme ci-dessus) |
| 0:30 | Acte 1 en direct (comme ci-dessus), jusqu'à l'e-mail |
| 2:00 | Acte 2 montré : « Il y a 20 minutes, robot éteint, j'ai ouvert la porte. » Onglet 4 : la règle, sa remédiation automatique, son **état de remédiation** (réussie) |
| 3:00 | Acte 3 : la chronologie (la porte ouverte il y a 20 minutes, Noncompliant, la remédiation, Compliant ; et les événements CloudTrail de l'acte 1) |
| 4:30 | La fin |

> 💬 *0:00 : « Au Lab 2, vous avez fermé ces portes à la main. Qui les ferme à 2 h du matin ? »*
>
> 💬 *0:45 : « Personne n'a rien touché. Le robot a lu l'événement CloudTrail et a refermé la porte. »*
>
> 💬 *1:15 : « Il sait même qui l'a ouverte, et d'où. »*
>
> 💬 *2:00 : « Les robots tombent en panne, ou personne ne les a déployés. Et alors ? »*
>
> 💬 *3:30 : « AWS Config n'empêche rien : il enregistre, il évalue, et ici il répare. Plus lent, mais
> il garde tout. »*
>
> 💬 *5:30 : « Un auditeur demande : SSH a-t-il été ouvert à Internet ces six derniers mois ? Voici la
> réponse, avec les noms et les heures. »*
>
> 💬 *7:00 : « Détecter vite, c'est le travail d'un robot. Prouver la conformité dans le temps, c'est
> celui d'AWS Config. Dans la vraie vie, on veut les deux. »*

### Bonus « expert » (3 minutes)

- **B1, l'événement que le robot a lu.** CloudWatch Logs, `/aws/lambda/self-closing-door-fast-robot` :
  une ligne JSON par appel (`openedBy`, `sourceIp`, `secondsOpen`). Puis EventBridge, le **modèle
  d'événement** de la règle : `AuthorizeSecurityGroupIngress` et `ModifySecurityGroupRules`, appels
  d'écriture seulement. Pourquoi la Lambda relit-elle le groupe au lieu de croire l'événement ? (Les
  deux appels placent l'ID du groupe à des endroits différents, et c'est l'état actuel qui compte.)
- **B2, le runbook.** Systems Manager > Automation > l'exécution : une étape `aws:executeScript`, le
  rôle assumé. Systems Manager > Documents > `AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules`
  > Content : le Python qui s'exécute. Il retire **toutes** les règles ouvertes au monde, sur tous les
  ports : très bien ici, dangereux sur un site web public (il fermerait aussi le 443). Limitez la
  portée des remédiations automatiques avec soin.
- **B3, l'élément de configuration.** Dans la chronologie, ouvrez un changement de configuration : le
  JSON qu'AWS Config a enregistré (`ipPermissions` avec `0.0.0.0/0`). La même chose en CLI :
  `aws configservice get-resource-config-history --resource-type AWS::EC2::SecurityGroup --resource-id sg-...`
- **B4, la même règle ailleurs.** Le contrôle **EC2.13** d'AWS Security Hub CSPM (« Security groups
  should not allow ingress from 0.0.0.0/0 or ::/0 to port 22 ») utilise cette même règle Config,
  `restricted-ssh`.

## Liste de répétition

AWS documente les mécanismes, pas les délais. Mesurez une fois, et notez ici les chiffres avec la date
et la Région :

| Mesure | Ce que dit AWS | Répétition (date, Région) |
|---|---|---|
| Déploiement : enregistreur / trail créés ou réutilisés | | |
| Première évaluation de la règle après le déploiement | Non documenté | |
| Acte 1 : porte fermée après (open-door.sh, et `secondsOpen` de la Lambda) | CloudTrail vers EventBridge : non documenté | |
| Acte 1 : e-mail reçu après | | |
| Acte 2 : NON_COMPLIANT après | « runs evaluations ... when there is a change in configuration » : pas de chiffre | |
| Acte 2 : remédiation réussie après (porte fermée après) | Pas de chiffre | |

- [ ] **L'étape console** appelle `AuthorizeSecurityGroupIngress` (le journal de la Lambda affiche
      `eventName`). Si vous modifiez une règle existante au lieu d'en ajouter une, c'est
      `ModifySecurityGroupRules` : le robot le gère aussi, vérifiez que son journal montre l'ID du
      groupe.
- [ ] **La remédiation garde les règles légitimes** (SSH du bureau, HTTPS du VPC).
- [ ] **La chronologie** montre : les changements de configuration, les événements CloudTrail avec
      votre utilisateur et les rôles des deux robots, les changements de conformité (il faut
      enregistrer `AWS::Config::ResourceCompliance`).
- [ ] **Acte 1 et Config :** robot rapide allumé, la règle est-elle passée NON_COMPLIANT ? La
      chronologie montre-t-elle un élément de configuration avec la règle ouverte ? (Cela décide de
      ce que vous dites à l'acte 3.)
- [ ] **Les e-mails :** le texte des messages « [fast robot] » et « [compliance robot] ».
- [ ] **Les liens des consoles** affichés par le script de déploiement ouvrent les bonnes pages (la
      console Config change ses adresses de temps en temps).
- [ ] **Trail d'organisation** (Control Tower) : le robot rapide réagit.
- [ ] **Qui a refermé la porte** dans CloudTrail : les noms de session du rôle de la Lambda et du rôle
      de remédiation (SSM Automation).

## Dépannage

| Symptôme | Cause et correction |
|---|---|
| Le robot rapide ne réagit jamais | Aucun trail ne journalise dans la Région (EventBridge ne reçoit alors aucun événement CloudTrail) : redéployez avec `--trail create`. Ou sa règle est désactivée : `bash scripts/robot.sh on`. Regardez son groupe de journaux : aucune ligne veut dire aucun événement |
| Le journal du robot dit `ignored: not the demo security group` | La règle a été ajoutée à un autre security group : utilisez `self-closing-door-backoffice` |
| La console dit que la règle existe déjà | La porte est déjà ouverte (un robot ne l'a pas encore refermée) : `bash scripts/status.sh` |
| La règle Config n'affiche aucun résultat, ou reste Compliant longtemps | L'enregistreur est arrêté ou n'enregistre pas les security groups en continu (`bash scripts/status.sh`, dernière ligne). Forcez une évaluation : la règle > Actions > **Re-evaluate** |
| NON_COMPLIANT, mais la porte reste ouverte | État de remédiation de la règle (ou `status.sh`) : FAILED ? Systems Manager > Automation > l'exécution montre l'erreur. Après 3 échecs en 60 secondes, Config ajoute une exception de remédiation : corrigez la cause, puis retirez l'exception |
| Le déploiement échoue : `MaxNumberOfConfigurationRecordersExceededException` | Un enregistreur existe, que la vérification n'a pas vu : `--recorder reuse` |
| Le déploiement échoue sur le canal de livraison | Un canal de livraison existe déjà : configurez AWS Config à la main, puis `--recorder reuse` |
| Le nettoyage s'arrête sur le canal de livraison | L'enregistreur tournait encore : `aws configservice stop-configuration-recorder --configuration-recorder-name default`, puis relancez le nettoyage |
| Pas d'e-mail | Abonnement non confirmé (cherchez le message d'AWS Notifications, et dans les spams) |
| PowerShell refuse de lancer les scripts | `powershell -ExecutionPolicy Bypass -File .\scripts\deploy.ps1` |

## Coût et nettoyage

Estimations, à vérifier pour votre Région ([tarifs AWS Config](https://aws.amazon.com/config/pricing/),
[tarifs Systems Manager](https://aws.amazon.com/systems-manager/pricing/)) :

- **AWS Config :** 0,003 US$ par élément de configuration enregistré (enregistrement continu), 0,001 US$
  par évaluation de règle. Quand la stack crée l'enregistreur, il enregistre d'abord une fois chaque
  security group de la Région (30 groupes : 9 cents), puis quelques éléments par démo. Quand elle
  réutilise le vôtre, seulement les changements de la démo.
- **SSM Automation :** 0,002 US$ par étape, plus 0,00003 US$ par seconde d'`aws:executeScript` : bien
  moins d'un cent par remédiation.
- **Lambda, EventBridge, e-mail SNS :** des fractions de cent.
- **Le trail, si la stack le crée :** la première copie des événements de gestion est gratuite ;
  quelques kilo-octets dans S3.
- **Le security group et le VPC :** gratuits.

Au total, quelques centimes. Après le cours :

```bash
bash scripts/cleanup.sh            # mêmes --region / --profile qu'au déploiement
```

```powershell
.\scripts\cleanup.ps1
```

- Tout ce qui est dans la stack part : security group, VPC, les deux robots, règle Config et
  remédiation, topic, rôles, groupe de journaux ; et l'enregistreur, le canal de livraison, le trail et
  le bucket **si la stack les a créés** (le script arrête d'abord l'enregistreur, puis vide et supprime
  le bucket conservé exprès).
- **Ce qui reste :** un enregistreur ou un trail qui existait avant la démo (jamais touché ; votre
  enregistreur garde l'historique du security group supprimé) ; l'historique des événements CloudTrail
  (90 jours, gratuit).

## Les questions qu'on vous posera

- **« Pourquoi ne pas l'empêcher, plutôt ? »** Il le faut aussi : moindre privilège (qui peut modifier
  les security groups), garde-fous, revues. Mais la prévention a des trous (un administrateur, une
  urgence). Les contrôles de détection et de correction rattrapent ce qui passe, et Config le prouve
  dans le temps.
- **« La remédiation automatique est-elle dangereuse ? »** Elle peut l'être. Ce runbook retire toutes
  les règles ouvertes au monde, sur tous les ports : sur un site web public, il fermerait le 443.
  Limitez sa portée (ici : un security group), testez-la, et préférez la simple notification quand un
  humain doit décider.
- **« AWS Config voit-il chaque changement ? »** En enregistrement continu, il enregistre les
  changements au fil de l'eau ; en enregistrement quotidien, un état par jour. Un changement de
  quelques secondes peut ne pas apparaître comme un élément de configuration à part : les événements
  CloudTrail restent.
- **« C'est la même chose que Security Hub ? »** Le contrôle EC2.13 de Security Hub CSPM utilise cette
  même règle Config. Security Hub rassemble les résultats ; AWS Config enregistre et évalue.

## Annexe : équivalents CLI des étapes console

```bash
SG=sg-0123456789abcdef0                       # le security group (sortie du déploiement)
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 22 --cidr 0.0.0.0/0   # ouvrir la porte
aws events disable-rule --name self-closing-door-fast-robot                                          # robot rapide éteint
aws configservice start-config-rules-evaluation --config-rule-names self-closing-door-restricted-ssh # Re-evaluate
aws configservice get-compliance-details-by-config-rule --config-rule-name self-closing-door-restricted-ssh
aws configservice describe-remediation-execution-status --config-rule-name self-closing-door-restricted-ssh
aws configservice get-resource-config-history --resource-type AWS::EC2::SecurityGroup --resource-id $SG
aws events enable-rule --name self-closing-door-fast-robot                                           # robot rapide allumé
```

## Ce que dit la documentation AWS (vérifié le 2026-12-17)

- [restricted-ssh](https://docs.aws.amazon.com/config/latest/developerguide/restricted-ssh.html) : identifiant
  `INCOMING_SSH_DISABLED`, type de ressource `AWS::EC2::SecurityGroup`, déclencheur « Configuration
  changes and Periodic », NON_COMPLIANT pour SSH depuis `0.0.0.0/0` ou `::/0`.
- [AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-remove-unrestricted-source-ingress.html) :
  paramètres `AutomationAssumeRole` et `SecurityGroupId` (tous deux obligatoires) ; permissions du rôle
  `ssm:StartAutomationExecution`, `ssm:GetAutomationExecution`, `ec2:DescribeSecurityGroups`,
  `ec2:RevokeSecurityGroupIngress`.
- [AWS-DisablePublicAccessForSecurityGroup](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-disablepublicaccessforsecuritygroup.html) :
  non retenu, il « fails with an InvalidPermission.NotFound error » dans un VPC non par défaut, sauf si
  les quatre motifs ouverts existent.
- [Configuration de remédiation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-remediationconfiguration.html) :
  `MaximumAutomaticAttempts` de 1 à 25 (5 par défaut), `RetryAttemptSeconds` (60 par défaut) ;
  la [remédiation automatique](https://docs.aws.amazon.com/config/latest/developerguide/setup-autoremediation.html)
  « can be initiated even for compliant resources » (instantané périmé).
- [Enregistreur de configuration](https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html) :
  « only one customer managed configuration recorder for each AWS account for each AWS Region » ;
  [DescribeConfigurationRecorders](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html)
  sans nom renvoie celui géré par le client.
- [Historique de conformité](https://docs.aws.amazon.com/config/latest/developerguide/view-manage-resource-console.html) :
  les événements de conformité de la chronologie demandent d'enregistrer `AWS::Config::ResourceCompliance`.
- [Événements CloudTrail dans EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) :
  « you must enable a CloudTrail trail with logging » ; les événements de gestion d'écriture
  correspondent à une règle dans l'état `ENABLED` par défaut.
- [Security Hub CSPM EC2.13](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html) :
  utilise la règle Config `restricted-ssh`.

## Sous le capot

```bash
python -m unittest discover -s tests -v
```

Les tests exécutent le code en ligne de la Lambda (lu dans `template.yaml`) avec de faux clients EC2 et
SNS, chaque script en bash et en Windows PowerShell contre un faux AWS CLI (`tests/fake_aws.py` : il
applique les vraies expressions `--query` et n'appelle jamais AWS), et vérifient que les scripts
n'utilisent que des sorties du template. Il faut PyYAML et boto3 (ou jmespath et botocore).

## Licence

[MIT](LICENSE)
