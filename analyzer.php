<?php
/**
 * Analisador de Segurança PHP — Segurança-PHP
 * ============================================
 * Escaneia código-fonte PHP em busca de vulnerabilidades comuns
 * (injeção de SQL, XSS, RCE, LFI, desserialização insegura, etc.)
 * usando análise heurística por linha + rastreamento simples de
 * variáveis "contaminadas" (taint tracking) vindas de entradas
 * do usuário ($_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES).
 *
 * Uso via linha de comando:
 *   php analyzer.php arquivo.php            (relatório em texto)
 *   php analyzer.php arquivo.php --json     (relatório em JSON)
 *
 * Uso como biblioteca:
 *   require 'analyzer.php';
 *   $relatorio = analisar_codigo(file_get_contents('arquivo.php'));
 *
 * Uso via web: ver index.php (interface de colar/enviar código).
 *
 * Isto é um scanner heurístico, não uma prova de segurança:
 * ele aponta trechos suspeitos para revisão humana. Falsos
 * positivos são possíveis — cada achado traz a recomendação.
 */

const SUPERGLOBAL = '\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)';

/**
 * Regras de detecção.
 * Cada regra: id, severidade, título, descrição e recomendação.
 * 'padrao' é testado na linha; 'taint' indica que a regra só
 * dispara quando a linha envolve variável contaminada ou
 * superglobal (os sumidouros — sinks — perigosos).
 */
function regras(): array
{
    return [
        [
            'id' => 'RCE-EVAL', 'severidade' => 'critica',
            'padrao' => '/\beval\s*\(/i',
            'titulo' => 'Uso de eval()',
            'descricao' => 'eval() executa uma string como código PHP. Se qualquer parte vier de entrada do usuário, é execução remota de código (RCE).',
            'recomendacao' => 'Remova o eval(). Use estruturas de controle, closures ou um parser dedicado no lugar.',
        ],
        [
            'id' => 'RCE-CREATE-FUNCTION', 'severidade' => 'critica',
            'padrao' => '/\bcreate_function\s*\(/i',
            'titulo' => 'Uso de create_function() (removida no PHP 8)',
            'descricao' => 'create_function() cria funções a partir de strings — equivalente ao eval() — e foi removida no PHP 8.0.',
            'recomendacao' => 'Substitua por closures (funções anônimas).',
        ],
        [
            'id' => 'RCE-PREG-E', 'severidade' => 'critica',
            'padrao' => '/\bpreg_replace\s*\(\s*[\'"][^\'"]*\/[a-z]*e[a-z]*[\'"]/i',
            'titulo' => 'preg_replace() com modificador /e',
            'descricao' => 'O modificador /e faz o texto de substituição ser executado como código PHP — RCE clássico.',
            'recomendacao' => 'Use preg_replace_callback() no lugar.',
        ],
        [
            'id' => 'RCE-EXEC', 'severidade' => 'critica', 'taint' => true,
            'padrao' => '/\b(exec|shell_exec|system|passthru|popen|proc_open)\s*\(/i',
            'titulo' => 'Execução de comando do sistema com entrada do usuário',
            'descricao' => 'Comandos de shell que recebem dados do usuário permitem execução de comandos arbitrários no servidor.',
            'recomendacao' => 'Evite comandos de shell. Se for inevitável, valide contra uma lista permitida (allowlist) e escape com escapeshellarg().',
        ],
        [
            'id' => 'RCE-EXEC-GERAL', 'severidade' => 'alta',
            'padrao' => '/\b(exec|shell_exec|system|passthru|popen|proc_open)\s*\(/i',
            'titulo' => 'Execução de comando do sistema',
            'descricao' => 'Funções de shell executam comandos no servidor. Mesmo sem entrada direta do usuário, revise se o argumento pode ser influenciado.',
            'recomendacao' => 'Prefira funções nativas do PHP. Se precisar do shell, use escapeshellarg() em cada argumento.',
        ],
        [
            'id' => 'SQLI-QUERY', 'severidade' => 'critica', 'taint' => true,
            'padrao' => '/\b(mysqli_query|mysql_query|pg_query|sqlite_query|odbc_exec)\s*\(/i',
            'titulo' => 'Possível injeção de SQL',
            'descricao' => 'Consulta SQL montada com dados vindos do usuário, sem prepared statements. Um atacante pode alterar a consulta.',
            'recomendacao' => 'Use prepared statements (mysqli_prepare/PDO::prepare) com parâmetros vinculados (bind_param/bindValue).',
        ],
        [
            'id' => 'SQLI-PDO', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/->\s*(query|exec)\s*\(/i',
            'titulo' => 'PDO::query()/exec() com entrada do usuário',
            'descricao' => 'query() e exec() não aceitam parâmetros. Dados do usuário concatenados aqui permitem injeção de SQL.',
            'recomendacao' => 'Use PDO::prepare() + execute() com placeholders.',
        ],
        [
            'id' => 'XSS-ECHO', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\b(echo|print)\b/i',
            'titulo' => 'Possível XSS refletido (saída sem escapar)',
            'descricao' => 'Dados vindos do usuário são exibidos sem escapar. Um atacante pode injetar HTML/JavaScript na página.',
            'recomendacao' => 'Escape a saída com htmlspecialchars($valor, ENT_QUOTES, \'UTF-8\') antes de exibir.',
        ],
        [
            'id' => 'LFI-INCLUDE', 'severidade' => 'critica', 'taint' => true,
            'padrao' => '/\b(include|require)(_once)?\b/i',
            'titulo' => 'Inclusão de arquivo com entrada do usuário (LFI/RFI)',
            'descricao' => 'include/require com caminho vindo do usuário permite ler ou executar arquivos arbitrários do servidor.',
            'recomendacao' => 'Nunca monte o caminho com entrada do usuário. Use um mapa fixo (allowlist) de arquivos permitidos.',
        ],
        [
            'id' => 'UNSERIALIZE', 'severidade' => 'critica', 'taint' => true,
            'padrao' => '/\bunserialize\s*\(/i',
            'titulo' => 'unserialize() com entrada do usuário',
            'descricao' => 'Desserializar dados controlados pelo atacante permite injeção de objetos e, em alguns casos, RCE.',
            'recomendacao' => 'Use json_decode() no lugar. Se precisar mesmo de unserialize(), passe [\'allowed_classes\' => false].',
        ],
        [
            'id' => 'SSRF-FILE', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\bfile_get_contents\s*\(/i',
            'titulo' => 'file_get_contents() com entrada do usuário (SSRF/LFI)',
            'descricao' => 'Ler arquivos ou URLs a partir de dados do usuário pode expor arquivos internos ou fazer requisições a serviços internos.',
            'recomendacao' => 'Valide o valor contra uma allowlist e bloqueie caminhos/URLs fora do esperado.',
        ],
        [
            'id' => 'FILE-WRITE', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\bfile_put_contents\s*\(/i',
            'titulo' => 'Escrita de arquivo com entrada do usuário',
            'descricao' => 'Escrever em arquivos com dados do usuário pode permitir sobrescrever arquivos do sistema ou gravar código malicioso.',
            'recomendacao' => 'Valide e sanitize o caminho e o conteúdo; restrinja a escrita a um diretório próprio e sem execução.',
        ],
        [
            'id' => 'EXTRACT', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\bextract\s*\(/i',
            'titulo' => 'extract() com entrada do usuário',
            'descricao' => 'extract() cria variáveis a partir de dados do usuário e pode sobrescrever variáveis importantes do programa.',
            'recomendacao' => 'Não use extract() com dados externos. Acesse os campos explicitamente.',
        ],
        [
            'id' => 'PARSE-STR', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\bparse_str\s*\(/i',
            'titulo' => 'parse_str() com entrada do usuário',
            'descricao' => 'parse_str() sem segundo argumento cria variáveis no escopo atual a partir da string — sobrescrita de variáveis.',
            'recomendacao' => 'Passe sempre o segundo argumento (array de destino) e valide os campos.',
        ],
        [
            'id' => 'HEADER-INJECTION', 'severidade' => 'media', 'taint' => true,
            'padrao' => '/\bheader\s*\(/i',
            'titulo' => 'header() com entrada do usuário',
            'descricao' => 'Cabeçalhos HTTP montados com dados do usuário podem permitir injeção de cabeçalho (CRLF) e redirecionamento aberto.',
            'recomendacao' => 'Remova quebras de linha do valor e valide URLs de redirecionamento contra uma allowlist.',
        ],
        [
            'id' => 'WEAK-HASH', 'severidade' => 'alta', 'taint' => true,
            'padrao' => '/\b(md5|sha1)\s*\(/i',
            'titulo' => 'Hash fraco (md5/sha1) com dado do usuário',
            'descricao' => 'md5 e sha1 são rápidos demais para senhas e sofrem ataques de dicionário e rainbow tables.',
            'recomendacao' => 'Use password_hash() com PASSWORD_DEFAULT e verifique com password_verify().',
        ],
        [
            'id' => 'UPLOAD', 'severidade' => 'media',
            'padrao' => '/\bmove_uploaded_file\s*\(/i',
            'titulo' => 'Upload de arquivo — validar tipo e extensão',
            'descricao' => 'Arquivos enviados pelo usuário precisam de validação: sem ela, é possível enviar scripts executáveis.',
            'recomendacao' => 'Valide extensão e MIME contra uma allowlist, renomeie o arquivo e guarde fora da raiz pública.',
        ],
        [
            'id' => 'MYSQL-DEPRECATED', 'severidade' => 'media',
            'padrao' => '/\bmysql_(connect|query|fetch|select_db|escape_string|real_escape_string)\s*\(/i',
            'titulo' => 'Funções mysql_* removidas (PHP 7+)',
            'descricao' => 'A extensão mysql foi removida do PHP 7. O código nem roda em versões atuais — e não tem prepared statements.',
            'recomendacao' => 'Migre para mysqli com prepared statements ou PDO.',
        ],
        [
            'id' => 'WEAK-RANDOM', 'severidade' => 'media',
            'padrao' => '/\b(rand|mt_rand|srand)\s*\(/i',
            'titulo' => 'Gerador aleatório fraco (rand/mt_rand)',
            'descricao' => 'rand() e mt_rand() são previsíveis e não servem para tokens, senhas ou chaves.',
            'recomendacao' => 'Use random_bytes() ou random_int() para qualquer valor de segurança.',
        ],
        [
            'id' => 'DISPLAY-ERRORS', 'severidade' => 'baixa',
            'padrao' => '/ini_set\s*\(\s*[\'"]display_errors[\'"]\s*,\s*[\'"]?(1|true|on)[\'"]?\s*\)/i',
            'titulo' => 'display_errors ativado em produção',
            'descricao' => 'Exibir erros em produção vaza caminhos, nomes de tabelas e detalhes internos para qualquer visitante.',
            'recomendacao' => 'Em produção, display_errors = Off e log_errors = On.',
        ],
        [
            'id' => 'REQUEST-USO', 'severidade' => 'baixa',
            'padrao' => '/\$_(REQUEST)\b/',
            'titulo' => 'Uso de $_REQUEST',
            'descricao' => '$_REQUEST mistura GET, POST e COOKIE — a origem do dado fica ambígua e cookies podem sobrescrever valores esperados.',
            'recomendacao' => 'Use $_GET ou $_POST explicitamente, conforme o caso.',
        ],
        [
            'id' => 'BACKTICK-EXEC', 'severidade' => 'critica', 'taint' => true,
            'padrao' => '/`[^`]*\$/',
            'titulo' => 'Execução de shell com backticks e variável',
            'descricao' => 'Comandos entre backticks são executados no shell. Com variável de entrada do usuário, é RCE.',
            'recomendacao' => 'Evite backticks para comandos; use funções nativas do PHP.',
        ],
    ];
}

/** Severidades em ordem de gravidade. */
function peso_severidade(string $sev): int
{
    return ['critica' => 4, 'alta' => 3, 'media' => 2, 'baixa' => 1][$sev] ?? 0;
}

/**
 * Analisa o código-fonte PHP e retorna o relatório.
 *
 * @return array{total:int, por_severidade:array, pontuacao:int, nivel:string, achados:array}
 */
function analisar_codigo(string $codigo): array
{
    $linhas = preg_split('/\R/', $codigo);
    $contaminadas = []; // variáveis vindas de entrada do usuário
    $achados = [];

    // Passo 1: rastrear variáveis contaminadas (taint tracking simples).
    foreach ($linhas as $linha) {
        // $var = $_GET[...] / $_POST[...] / $_REQUEST / $_COOKIE / $_FILES
        if (preg_match_all('/\$([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*)\s*=\s*[^;]*' . SUPERGLOBAL . '/', $linha, $m)) {
            foreach ($m[1] as $var) {
                $contaminadas[$var] = true;
            }
        }
        // $var = $outra_contaminada (propagação simples)
        if (preg_match_all('/\$([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*)\s*=\s*[^;]*\$([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*)/', $linha, $m)) {
            foreach ($m[1] as $i => $var) {
                if (isset($contaminadas[$m[2][$i]])) {
                    $contaminadas[$var] = true;
                }
            }
        }
        // filter_input / filter_var com validação = descontamina
        if (preg_match_all('/\$([a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*)\s*=\s*[^;]*\bfilter_(input|var)\s*\(/', $linha, $m)) {
            foreach ($m[1] as $var) {
                unset($contaminadas[$var]);
            }
        }
    }

    // Passo 2: aplicar as regras linha a linha.
    foreach ($linhas as $num => $linha) {
        $numero = $num + 1;
        $trim = trim($linha);
        if ($trim === '' || str_starts_with($trim, '//') || str_starts_with($trim, '#') || str_starts_with($trim, '*')) {
            continue;
        }
        $tem_superglobal = (bool) preg_match('/' . SUPERGLOBAL . '/', $linha);
        // Uma variável contaminada usada só como índice de array
        // ($mapa[$entrada]) lê de um mapa fixo — não conta como
        // dado do usuário chegando ao sumidouro.
        $linha_sem_indices = preg_replace('/\[[^\]]*\$[a-zA-Z_\x80-\xff][a-zA-Z0-9_\x80-\xff]*[^\]]*\]/', '[]', $linha);
        $tem_contaminada = false;
        foreach (array_keys($contaminadas) as $var) {
            if (preg_match('/\$' . preg_quote($var, '/') . '\b/', $linha_sem_indices)) {
                $tem_contaminada = true;
                break;
            }
        }
        $tem_entrada_usuario = $tem_superglobal || $tem_contaminada;

        foreach (regras() as $regra) {
            if (!preg_match($regra['padrao'], $linha)) {
                continue;
            }
            // Regra de sumidouro (taint): só dispara com entrada do usuário.
            if (!empty($regra['taint']) && !$tem_entrada_usuario) {
                continue;
            }
            // Evita duplicar RCE-EXEC quando já houve achado de execução na linha.
            if ($regra['id'] === 'RCE-EXEC-GERAL' && $tem_entrada_usuario) {
                continue; // RCE-EXEC (critica) já cobre o caso
            }
            $achados[] = [
                'linha' => $numero,
                'codigo_linha' => $linha,
                'id' => $regra['id'],
                'severidade' => $regra['severidade'],
                'titulo' => $regra['titulo'],
                'descricao' => $regra['descricao'],
                'recomendacao' => $regra['recomendacao'],
            ];
        }
    }

    // Ordena por severidade e linha.
    usort($achados, function ($a, $b) {
        $d = peso_severidade($b['severidade']) <=> peso_severidade($a['severidade']);
        return $d !== 0 ? $d : ($a['linha'] <=> $b['linha']);
    });

    $por_sev = ['critica' => 0, 'alta' => 0, 'media' => 0, 'baixa' => 0];
    foreach ($achados as $a) {
        $por_sev[$a['severidade']]++;
    }

    // Pontuação 0–100.
    $pontuacao = max(0, 100
        - $por_sev['critica'] * 25
        - $por_sev['alta'] * 10
        - $por_sev['media'] * 5
        - $por_sev['baixa'] * 2);
    $nivel = $por_sev['critica'] > 0 ? 'CRÍTICO'
        : ($por_sev['alta'] > 0 ? 'ALTO'
        : ($por_sev['media'] > 0 ? 'MÉDIO'
        : ($por_sev['baixa'] > 0 ? 'BAIXO' : 'SEGURO')));

    return [
        'total' => count($achados),
        'por_severidade' => $por_sev,
        'pontuacao' => $pontuacao,
        'nivel' => $nivel,
        'achados' => $achados,
    ];
}

/** Imprime o relatório em texto no terminal. */
function imprimir_relatorio_texto(string $arquivo, array $relatorio): void
{
    echo "=== Analisador de Segurança PHP ===\n";
    echo "Arquivo: {$arquivo}\n";
    echo "Pontuação: {$relatorio['pontuacao']}/100  |  Nível de risco: {$relatorio['nivel']}\n";
    echo "Achados: {$relatorio['total']}  (críticos: {$relatorio['por_severidade']['critica']}, altos: {$relatorio['por_severidade']['alta']}, médios: {$relatorio['por_severidade']['media']}, baixos: {$relatorio['por_severidade']['baixa']})\n";
    echo str_repeat('-', 70) . "\n";
    if ($relatorio['total'] === 0) {
        echo "Nenhum problema encontrado. Lembre-se: isto é uma análise heurística — revise o código mesmo assim.\n";
        return;
    }
    foreach ($relatorio['achados'] as $a) {
        echo "[{$a['severidade']}] Linha {$a['linha']} — {$a['titulo']} ({$a['id']})\n";
        echo "    Código: " . trim($a['codigo_linha']) . "\n";
        echo "    {$a['descricao']}\n";
        echo "    Recomendação: {$a['recomendacao']}\n\n";
    }
}

// --- CLI ---
if (PHP_SAPI === 'cli' && isset($argv) && realpath($argv[0] ?? '') === realpath(__FILE__)) {
    if (!isset($argv[1]) || in_array($argv[1], ['-h', '--help'], true)) {
        echo "Uso: php analyzer.php arquivo.php [--json]\n";
        exit($argv[1] ?? null ? 0 : 1);
    }
    $arquivo = $argv[1];
    if (!is_file($arquivo)) {
        fwrite(STDERR, "Arquivo não encontrado: {$arquivo}\n");
        exit(1);
    }
    $relatorio = analisar_codigo(file_get_contents($arquivo));
    if (in_array('--json', $argv, true)) {
        echo json_encode($relatorio, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE) . "\n";
    } else {
        imprimir_relatorio_texto($arquivo, $relatorio);
    }
    exit($relatorio['por_severidade']['critica'] > 0 ? 2 : 0);
}
