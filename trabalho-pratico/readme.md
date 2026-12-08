# SSI 2025/26: Relatório de Projeto



## 1. Introdução

Elaborou-se um sistema de mensagens encriptadas ponta-a-ponta, ou seja, de forma a que só se encontrem legíveis localmente para um cliente autenticado com a conta destinatária.



## 2. Estrutura e Funcionamento

O sistema é composto pelos seguintes módulos:

### `alarmClient.py`

O cliente executável, que se responsabiliza por comunicar com o servidor de acordo com os comandos que recebe do módulo de front-end.

### `alarmServer.py`

O servidor executável, que se responsabiliza por:
- instanciar a infraestrutura de chaves públicas.
- responder aos pedidos dos clientes, interagindo com camada de lógica de negócio.

### `bsonChannel.py`

Define um canal de comunicação legível (*plaintext*) em formato BSON, composto por um fluxo de escrita e outro de leitura.

É usado como base para comunicação de pedidos e respostas entre cliente e servidor.

### `secureChannel.py`

Define um canal de comunicação encriptada, composto por um canal legível junto a primitivas de autenticidade criptográfica de modo a que um cliente e um servidor consigam comunicar com autenticação mútua e confidencialidade auferida por estabelecimento de um segredo comum.

### `domain.py`

Inclui classes que definem a camada de lógica de negócio que o servidor instancia para registar contas e os envelopes confidenciais às quais são destinados.

### `crypto.py`

Coleção de operações criptográficas recorrentes baseadas na biblioteca `cryptography`.

### `ui.py`

*Front-end* do cliente que fornece interação baseada em REPL.

### `pki.py`

Biblioteca de importação e exportação de material criptográfico de identidade/longo-prazo (chaves RSA secretas e certificados de chave pública).



## 3. Comunicação Cliente-Servidor

A **confidencialidade** de comunicação entre cliente e servidor assenta no estabelecimento de uma chave simétrica entre eles com recurso ao esquema Station-to-Station, implementado pelos métodos `serverHandshake()` e `clientHandshake()` da classe `SecureChannel`. São chamados pelos respetivos no início de cada sessão.

Esta solução aufere **autenticidade irrepudiável** pois exige verificação recíproca dos certificados de ambos como emitidos pelo certificado raíz (CA), que é gerado pelo servidor antes do seu próprio arranque.

Também aufere ***forward secrecy*** entre sessões, na medida em que, para cada uma delas, é estabelecida uma chave secreta diferente derivada dum segredo comum.

Estabelecida a chave de sessão, os métodos `send()`/`recv()`/`request()` de `SecureChannel` ficam disponíveis para uso. Envios e receções são encriptados/desencriptados com a chave simétrica de sessão e tomam um contador incremental como dado associado para a cifra AESGCM, assim inibindo ataques de reprodução.

***Exemplo:** O cliente envia o seu 3º pedido ao servidor nessa sessão, i.e. com o número 2 como dado associado. Se um atacante tentar repetir o pedido, este vai ser rejeitado pois o servidor espera que o próximo pedido tenha o número 3 como dado associado. O atacante não consegue providenciar tal sem invalidar a autenticidade à qual o número do seu pedido se sujeita.*



## 4. Comunicação Remetente-Destinatário

A **confidencialidade** nas mensagens entre contas baseia-se na impossibilidade de desencriptá-las sem conhecimento da chave secreta de identidade do destinatário, que nunca é posta em rede. A lógica está expressa nas classes `ReadCommandHandler` e `WriteCommandHandler` do módulo `alarmClient`.

Uma primeira estratégia baseou-se na encriptação da mensagem (junta à sua assinatura pelo remetente) diretamente com a chave pública de identidade do destinatário.

No entanto, visto que chaves assimétricas não têm desempenho adequado para encriptação de dados com tamanho tão arbitrariamente grande como mensagens podem atingir, adotou-se antes uma estratégia de **encapsulamento de chave simétrica**. Essencialmente, uma chave simétrica aleatória é gerada para encriptar a mensagem assinada e, posteriormente, esta chave efémera é encriptada com a chave pública de identidade do destinatário.

Esta solução aufere **autenticidade irrepudiável**, visto que a mensagem segue junta com a assinatura da mesma efetuada com a chave secreta de identidade do remetente, que o destinatário verifica com a respetiva chave pública transmitida em certificado pelo servidor.

Neste caso não há ***forward secrecy***, pois não há estabelecimento de nenhum segredo mútuo entre duas contas.



## 5. Possíveis Expansões

Não há encriptação das chaves secretas de identidade escritas em ficheiro, o que é um ponto evidente de potencial melhoria. Tanto isto como a introdução de persistência dos dados do servidor (que para já são mantidos em memória) são bons candidatos a encriptação baseada em palavra-passe.

O servidor é assumido confiável no que conta à marcação de hora de chegada dos envelopes. Poderia ter sido introduzido um "servidor cronológico" secundário ao qual o servidor de armazenamento enviaria hashes dos envelopes para assinar junto a uma marcação de hora, que o destinatário poderia verificar à chegada.



## 6. Modo de Funcionamento

Servidor:

```bash
$ python alarmServer.py
```

Cliente:
```bash
# [-d]: modo debug, expõe transmissão de pedidos
$ python alarmClient.py [-d]  
```