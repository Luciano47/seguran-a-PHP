# 🔒 Analisador de Segurança PHP

Analisador estático simples, em PHP, que escaneia código-fonte PHP em busca de vulnerabilidades comuns — e explica como corrigir cada uma.

## O que ele detecta

| Categoria | Exemplos |
|---|---|
| SQL Injection | consultas montadas com `$_GET`/`$_POST` sem prepared statements |
| XSS refletido | `echo`/`print` de dados do usuário sem `htmlspecialchars()` |
| Execução remota de código (RCE) | `eval()`, `create_function()`, `preg_replace` com `/e`, comandos de shell com entrada do usuário |
| Inclusão de arquivos (LFI/RFI) | `include`/`require` com caminho vindo do usuário |
| Desserialização insegura | `unserialize()` com dados do usuário |
| SSRF / leitura arbitrária | `file_get_contents()` com entrada do usuário |
| Senhas fracas | `md5()`/`sha1()` para senhas |
| Código legado | funções `mysql_*` (removidas no PHP 7+), `rand()` para tokens, `display_errors` ligado, `$_REQUEST`, `extract()` |

O scanner faz **rastreamento de variáveis contaminadas**: se um valor vem de `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE` ou `$_FILES` e chega a um ponto perigoso (`echo`, consulta SQL, `include`, `exec`...), ele é sinalizado. Valores validados com `filter_input()`/`filter_var()` são considerados limpos.

Cada achado traz: linha, severidade (crítica, alta, média, baixa), explicação e recomendação de correção. O relatório inclui uma pontuação de 0 a 100 e um nível de risco.

> ⚠️ Análise heurística: aponta trechos suspeitos para revisão humana. Pode haver falsos positivos e problemas que o scanner não detecta. Não é prova de segurança.

## Como usar

### No terminal

```bash
php analyzer.php arquivo.php            # relatório em texto
php analyzer.php arquivo.php --json     # relatório em JSON
```

O código de saída é `2` quando há achado crítico (útil para CI), `0` caso contrário.

### Na web (demonstração online)

Coloque `analyzer.php` e `index.php` na mesma pasta de um servidor PHP e acesse `index.php`. Dá para colar o código ou enviar um arquivo `.php`.

### Testar com os exemplos

```bash
php analyzer.php exemplo-vulneravel.php   # deve encontrar vários problemas
php analyzer.php exemplo-seguro.php       # deve passar limpo
```

## Publicar no GitHub

O repositório do projeto é [`Luciano47/seguran-a-PHP`](https://github.com/Luciano47/seguran-a-PHP) (hoje só tem um README vazio). Para subir este código:

```bash
git clone https://github.com/Luciano47/seguran-a-PHP.git
cd seguran-a-PHP
# copie analyzer.php, index.php, exemplo-*.php e este README para cá
git add .
git commit -m "Adiciona analisador de segurança PHP v1"
git push origin main
```

## Demonstração online gratuita

PHP precisa de um servidor — o GitHub Pages **não** executa PHP (só arquivos estáticos). Opções gratuitas com PHP:

- **InfinityFree** — hospedagem PHP gratuita com MySQL; basta subir os arquivos por FTP e acessar o endereço fornecido.
- **AwardSpace** — plano gratuito com PHP.
- **Render / Railway** — plano gratuito exige um pouco mais de configuração (Docker ou buildpack PHP).

O projeto foi feito para rodar sem banco de dados e sem dependências: só subir `analyzer.php` + `index.php`.

## Estrutura

```
analyzer.php             # motor de análise (regras + taint tracking) — usável via CLI, web ou biblioteca
index.php                # interface web: colar código ou enviar arquivo
exemplo-vulneravel.php   # exemplo com problemas, para testar o scanner
exemplo-seguro.php       # exemplo com boas práticas, deve passar limpo
README.md                # este arquivo
```

## Próximos passos (ideias)

- Análise por tokens (`token_get_all`) para menos falsos positivos
- Detecção de CSRF (formulários sem token) e de senhas hardcoded
- Exportar relatório em HTML
- Suporte a escanear uma pasta inteira de uma vez
