# 4.1. Conceitos de Segurança

### Garantias da Segurança Criptográfica

1. **Confidencialidade**:
    Informação só está acessível a participantes pretendidos.

2. **Integridade**:
    Informação adulterada é detetável.

3. **Disponibilidade**:
    Acesso à informação não consegue ser cortado.

4. **Autenticidade**:
    Há prova de identidade do emissor perante os participantes pretendidos. 
    I.e.: Informação enviada por impostores é detetável.

5. **Não-Repúdio**:
    Há prova de identidade do emissor perante qualquer partido.

6. **Anonimidade (bónus)**:
    O emissor é totalmente desconhecido.

---

# 5.1. Cifras Modernas

## Cifras Simétricas Modernas

### One-Time Pad

Para cada i-ésimo bit da mensagem e da chave...

```
k[] = RNG()

# i == i-th bit

enc: XOR(p[i], k[i]) ---> c[i]
dec: XOR(c[i], K[i]) ---> p'[i]

```

Problemas:
- Chaves não-reutilizáveis, totalmente aleatórias e de tamanho >= que a mensagem
- Difusão de grau 0 (um bit de mensagem afeta exatamente um bit do criptograma)

### Cifras de Fluxo (Stream Ciphers)

Análogo à palavra-chave na cifra de Vigenère, toma-se uma chave-semente, de tamanho fixo, e gera-se um "fluxo-chave" (keystream) periódico que serve de aproximação computável ao one-time pad.

O fluxo-chave deve ser (pelo menos) pseudoaleatório. Isto implica que periodicidade só seja permitida caso mais longa que a prória mensagem, evitando quebras da cifra por análise.

```
k[] = PRNG(seed= key)

# i == i-th bit

enc: XOR(p[i], k[i]) ---> c[i]
dec: XOR(c[i], k[i]) ---> p'[i]

# encryption: (P, key) ---> C
# decryption: (C, key) ---> P'

```

### Cifras de Fluxo Síncronas  

O fluxo-chave, combinado bit-a-bit com a mensagem para formar o criptograma, é gerado sem *qualquer* feedback por parte do conteúdo da mensagem.

Chama-se *síncrona* pois há uma correspondência 1-1 entre um bit da chave e do conteúdo sem qualquer influência de bits prévios. Sendo assim, adicionar ou subtrair bits interiores em C resultará num P'[i..N] erróneo desde a primeira posição i afetada.

Por outro lado, alterar um C[i] pontual só resultará num P'[i] erróneo, sem efeito no resto da mensagem - Portanto, tem *nível 0 de propagação/difusão de erros*.

Isto torna estas cifras sujeitas a *ataques ativos*, onde um atacante vagamente consciente da estrutura de P pode trocar certos bits C[i] para resultar num P'[i] pretendido sem estragar dados vizinhos.

### Cifras de Fluxo Auto-Sincronizantes / Assíncronas

O fluxo-chave, combinado bit-a-bit com a mensagem para formar o criptograma, é gerado segundo feedback dos últimos n bits do criptograma a serem formados.

Chama-se *auto-sincronizante* pois a adulteração de C (independentemente do género) só causa corrupção em P'[i..i+n], após isso voltando a estar correta pois C[i] deixa de ter influência no desencriptador - i.e. retomam à sincronia. Portanto, têm nível >0 de propagação/difusão de erros.

São mais tolerantes ao ruído de transmissão; por outro lado, sujeitam-se mais a *ataques de reprodução* (i.e. replicação anómala de mensagens), onde um C replicado acaba por atingir sincronia no desencriptador, enquanto que com uma cifra síncrona só obteria lixo.   

### Nonces

Relembre-se como a segurança do one-time pad recai sobre usar *chaves irrepetíveis*, caso contrário consegue-se obter as mensagens originais sem a chave comum aos criptogramas.

```
(C1 = P1 xor K) && (C2 = P2 xor K)

<=> C1 xor C2 = (P1 xor K) xor (P2 xor K)
<=> C1 xor C2 = P1 xor P2
```

O gerador pseudoaleatório duma cifra de fluxo, sendo determinístico, deve portanto ser chamado com sementes únicas, o que na prática é algo inconveniente.

Para colmatar isto, passa-se como semente uma chave constante combinada com um *número irrepetível (nonce)*, que vai junto ao criptograma para o desencriptador, ciente da chave constante, conseguir gerar o mesmo fluxo-chave. 

```
k[] = PRNG(seed= key+nonce)

# i == i-th bit

enc: XOR(p[i], k[i]) ---> c[i]    
dec: XOR(c[i], k[i]) ---> p'[i]   

# encryption:       (P, key) ---> nonce+C
# decryption: (nonce+C, key) ---> P'

```

### Cifras de Bloco

São cifras que, em vez de processar bit-a-bit uma mensagem de tamanho arbitrário, processam inteiramente uma mensagem de tamanho fixo B com uma chave de tamanho fixo L.

Para processar mensagens de tamanho arbitrário, parte-se a mensagem em blocos de tamanho compatível e itera-se sobre cada um dos blocos. Cada iteração é chamada de *ronda*.

Cada ronda tem a sua própria *chave de ronda RK[i]* derivada duma chave original, que é expandida de modo a ter tamanho divisível pelo número de rondas.

Como os blocos são de tamanho fixo, se o fim da mensagem não preencher o bloco completo é necessário usar *padding*. Convencionalmente a região do padding preenche-se com o seu próprio tamanho repetido em cada elemento (PKCS7).

### Cifras de Bloco: Modo "Electronic Code Book" (ECB)

A mensagem é partida em blocos e cada um é cifrado independentemente *com a mesma chave*.

Se a mensagem contiver múltiplos blocos pB de dados iguais, os cB também serão iguais, o que *revelará padrões sobre a mensagem original (determinista)*. À conta disso, é um modo *inseguro* para mensagens poli-bloco.

```
# i == i-th block

enc: BCipher(pB[i], key) ---> cB[i]    
dec: BCipher(cB[i], key) ---> pB'[i]   

# encryption: (pad(P), key) ---> C
# decryption:      (C, key) ---> unpad(P')

```

### Cifras de Bloco: Modo "Cipher Block Chaining" (CBC)

No modo ECB cada cifra encriptava pB[i]. Agora CBC encripta cB[i-1] XOR pB[i] = cB[i], começando com um *vetor de inicialização* aleatório: iv XOR pB[0] = cB[0]. 

Sendo assim, cada pB[i] depende de cB[i-1] para ser desencriptado, mesmo uma chave comum a todos. Sendo combinados com XOR, adulterações a certo bit de cB[i] afetem todo o cB[i] mais um bit do cB[i+1].

**Observações sobre o vetor de inicialização...**

Chaves nas cifras de bloco *não são necessariamente de uso único* pois não funcionam da mesma maneira que o one-time pad (tirando modos específicos). Se múltiplas mensagens podem ser encriptadas com a mesma chave, então deve ser *introduzido um nível de não-determinismo* para que dois P iguais não resultem em dois C iguais dado uma chave comum.

Para isto, o CBC usa um iv aleatório - não necessariamente único, embora não seja má ideia - para que duas mensagens de k e pB[0] iguais não retornem cB[0] iguais. 

O iv é enviado junto a C para o desencriptador tal como se faz com o nonce nas cifras de fluxo.

```
# i == i-th block

v = (i==0)? RNG() : cB[i-1]

enc: BCipher(      XOR(pB[i],v) , key) ---> cB[i] 
dec:     XOR(   BCipher(c[i],key) , v) ---> pB'[i]

# encryption:    (P, key) ---> iv+C 
# decryption: (iv+C, key) ---> P 

```

### Cifras de Bloco: "Counter Mode" (CTR)

É um modo que simula uma cifra de fluxo, mas bloco-a-bloco.
O bloco pB[i] é processado *paralelamente* usando como chave uma combinação da chave rk[i] (proveniente da expansão da chave-mestra) com um "vetor contador" v[i] = iv + i, sendo que iv é, como esperado, um *nonce*.

Acarreta os problemas das cifras de fluxo: o criptograma não difunde adulterações (erros só impactam próprio bit) e pode ser expandido/truncado no fim sem afetar o que está no início.

### Maleabilidade

Até agora viram-se duas propriedades das cifras:

1. Confusão
   Grande efeito em C/P' quando muda um bit k[i].
   Previne ataques baseados no adivinhar de k.

2. Propagação de erro
   Pouco efeito em P' quando *acidentalmente* muda um bit c[i].

Mas ainda falta prevenção contra outro tipo de ataque:

1. Maleabilidade:
   Previsível efeito em P' quando *deliberadamente* muda um bit c[i].
   Grosseiramente inversa à propagação de erro.
   Os dois conceitos formam um compromisso de robustez vs segurança.
   Ex: one-time pad não propaga erros mas é maleável por bit-flip.


## 5.2. Chaves

### Funções Unidirecionais (One-Way)

É unidirecional uma função f tal que...

1. f(x) é *fácil* de computar dado x.
2. x é *dificil* de computar dado f(x).

Existência de funções unidirecionais é um fundamento da segurança criptográfica.

### Funções de Hashing Criptográficas

É uma função unidirecional que, passada uma string binária de tamanho arbitrário, retorna uma string binária de tamanho constante.

```
H : {0,1}^* -> {0,1}^n
```

É evidente que não é injetiva; há necessariamente colisões. No entanto, estas deverão ser substancialmente difíceis de encontrar graças à unidirecionalidade.

Este tipo de funções baseia-se em iteração, pois assim é fácil regular o quão veloz a sua execução é.

### Funções de Derivação de Chave (Key Derivation Functions - KDF)

É uma função de hashing que retorna uma chave criptográfica tomando como argumento qualquer outro dado secreto.

Serve, por exemplo, para gerar uma chave aceitável partindo duma não que não o seja (ex: password comum).

KDFs são deliberadamente mais intensivas em hardware (mais iterações), de modo a mitigar ataques de dicionário ou força-bruta.

### Gestão de Chaves

Chaves podem ser classificadas como...

1. **Estáticas** - de longo prazo
2. **Efémeras** - de curto prazo

Regra geral, devem ter *o prazo mais curto possível*: cada vez menor quanto mais frequentemente se usem e quanto mais crítica a informação que protegem. 

Criptografia simétrica favorece o uso de chaves efémeras. Por exemplo, o estabelecimento dum *canal seguro baseia-se em chaves de sessão*.

Chaves *não devem ser reutilizadas*, mas sim derivadas para cada uso com uma KDF, guardando a chave-mestra em condições seguras.

Chaves *comprometidas/expiradas devem ser eliminadas*.

Backups de chave devem basear-se em "threshold secret-sharing", i.e. distribuída em fragmentos de forma a que nenhum nó particular do grupo possua informação inteligível sobre ela.

## 6.1. Criptografia Assimétrica

### Distribuição de Chaves

A criptografia simétrica permite comunicação segura tendo por base uma chave conhecida por ambos os partidos. No entanto, implica a existência dum outro canal seguro por onde comunicar essa chave - uma falácia circular!

### Canal de Distribuição de Chaves (Key Distribution Center - KDC)

Uma forma de implementar isto é tendo uma entidade terceira assumidamente fidedigna que se encarregue de instanciar o canal de comunicação e gerar a chave de sessão: um *protocolo de distribuição de chaves*.

Esta estratégia baseia-se então numa arquitetura cliente-servidor. Para assegurar a autenticidade, implica que os clientes se registem no servidor, ergo terem uma chave estática cada um da qual se derivam as chaves efémeras a cada vez que um canal é criado para falar com outro cliente.

A tamanha gestão de chaves envolvida faz disto uma estratégia não escalável à magnitude da internet, mas perfeitamente aceitável para redes mais pequenas como LAN.

Ver: Protocolo Kerberos

### Estabelecimento de Chave: Protocolo Tri-Passagem de Shamir

Considere-se que A pretende enviar uma mensagem a B, simetricamente encriptada.
Cada um dos dois tem uma chave secreta própria.

```
 let...
    enc(),dec() <- commutative symmetric crypto functions 

   [A]                     [B]
    |                       |
    | encA(m)               |
  m |-------------------->>>|
    |                       |
    |                       |
    |          encB.encA(m) |
    |<<<--------------------|
    |                       |
    |                       |
    | decA.encB.encA(m)     |
    | == encB.decA.encA(m)  |
    | == encB(m)            |
    |-------------------->>>| decB.encB(m)
    |                       | == m
    |                       |
    |                       |

```

Note-se os seguintes factos:
- Chaves nunca são partilhadas de todo.
- A mensagem viaja sempre encriptada.


### Estabelecimento de Chave: Troca de Chaves Diffie-Hellman

Adote-se outra estratégia: pré-estabelecer uma chave comum antes do envio.
Cada um continua a ter uma chave secreta própria.

```
 let...
    p   <- public base value
    F() <- commutative one-way function, shown infix
    a,b <- A and B's respective secret keys
    k   <- the agreed key that's derived
            where k == p F a F b
                    == p F b F a  {F is commutative}  

            [A]                     [B]
             |                       |
             | p, p F a              |
           a |-------------------->>>| (p F a) F b
             |                       | == k
             |                       |
             |                       |
             |                 p F b |
 (p F b) F a |<<<--------------------| b
 == k        |                       |
             |                       |
           _____________________________
                - begin messaging -   

```

Daqui para a frente já podem usar uma cifra simétrica com essa chave derivada, *sem que um saiba a chave secreta do outro*.

Note-se os seguintes factos:
- Chaves secretas nunca são partilhadas.
- Aufere-se anonimato, pois A só conhece de B a sua chave pública (p F b).

À custa do anonimato, um intruso I pode efetuar uma *ataque man-in-the middle*, passando o seu (p F i) a ambos A e B. Estabelecem-se então dois canais diferentes onde, se I não adulterar mensagens antes de as encaminhar para o recetor desejado, não há forma de detetar que A e B não comunicam diretamente.


### Criptografia Assimétrica (aka "de Chave Pública")

Diffie e Hellman descrevem um participante A como tendo uma *chave secreta* skA ("a" no diagrama anterior) e uma *chave pública* pkA ("p F a" no diagrama anterior).

Previamente só se usou o conceito de chave secreta para derivar uma chave simétrica k. No entanto, pode ser estabelecido um sistema onde...

- ...encriptação faz-se com pkA.
- ...desencriptação faz-se com skA.

```
 let...
    skX, pkX <- participant X's secret and public keys
    encX()   <- encryption function with public key pkX
    decX()   <- decryption function with secret key skX
    
            [A]                     [B]
    skA, pkA |                       | skB, pkB
             |                       |
             |                   pkB |
             |<<<--------------------|         
             |                       |
             | encB(m)               |
           m |-------------------->>>| decB.encB(m)
             |                       | == m
             |                       |
```

Intuição:

1. Qualquer partido pode encriptar, pois é feito com uma chave pública.
2. Só pode desencriptar quem possuir a chave secreta.
3. Contrário à simétrica, não é necessário estabelecer uma chave com o emissor em cada sessão.
4. Pares (sk, pk) representam chaves estáticas.

Em particular, o ponto 3 mostra que é possível comunicar assincronamente, pois já é sabida a chave a utilizar para envio de criptogramas a um participante.

O único requisito é um esquema criptográfico tal que dec(sk, enc(pk,m)) == m.


### Criptografia  Assimétrica: Permutações-Alçapão (Trapdoor)

Considere-se y = f(t,x) onde y é um valor conhecido.
Se for difícil x = f^-1(t,y) não conhecendo t também, então f é uma função-alçapão. 

Ou seja, f é uma função-alçapão por ser unidirecional exceto para t conhecido.

*Ex:* É difícil fatorizar o produto de dois primos grandes.
      No entanto, conhecendo um deles, é fácil descobrir o outro. 

Inverter enc(pk, m) - i.e. realizar dec(_, enc(ok,m)) - é difícil exceto se sk for sabido. Portanto, enc() é uma função-alçapão e sk é o argumento t.


## 6.2. MACs e Encriptação Autenticada

### Funções de Hashing

**Situação de criptografia assimétrica:**
Suponha-se que A quer transferir um ficheiro mas I tenta atacar...

- *trocando o ficheiro por outro com mesma hash: (m', h)*
  Na verdade é difícil para as funções de hashing criptográficas mais comuns.

- *criando um novo par ficheiro-hash: (m', h')*
  Fácil se tiver controlo sobre o site.

Logo, funções de hash sozinhas não garantem nem integridade nem autenticidade.
Isto é resolvido com assinaturas digitais.

**Situação de criptografia simétrica:**
Suponha-se que A quer enviar uma mensagem pública a B mas I tenta um...

- *criando um novo par mensagem-hash: (m', h')*
  Fácil se tiver controlo sobre o canal.

Logo, funções de hash sozinhas não garantem nem integridade nem autenticidade.
Isto é resolvido com códigos de autenticidade de mensagem (MACs).

