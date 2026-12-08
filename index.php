<?php
/**
 * Analisador de Segurança PHP — interface web
 * Cole o código PHP ou envie um arquivo .php e veja o relatório.
 * Para usar: coloque analyzer.php e index.php na mesma pasta de um
 * servidor PHP e acesse index.php no navegador.
 */
require_once __DIR__ . '/analyzer.php';

$codigo = '';
$nome_arquivo = '';
$relatorio = null;
$erro = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!empty($_FILES['arquivo']['tmp_name']) && is_uploaded_file($_FILES['arquivo']['tmp_name'])) {
        $nome_arquivo = $_FILES['arquivo']['name'];
        $codigo = file_get_contents($_FILES['arquivo']['tmp_name']);
    } elseif (!empty($_POST['codigo'])) {
        $codigo = $_POST['codigo'];
        $nome_arquivo = 'código colado';
    } else {
        $erro = 'Cole um código PHP ou envie um arquivo .php para analisar.';
    }
    if ($codigo !== '') {
        $relatorio = analisar_codigo($codigo);
    }
}

$cores = ['critica' => '#c0392b', 'alta' => '#e67e22', 'media' => '#f1c40f', 'baixa' => '#3498db'];
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Analisador de Segurança PHP</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f4f6f8; color: #222; }
  header { background: #1a1a2e; color: #fff; padding: 28px 20px; }
  header h1 { margin: 0 0 6px; font-size: 26px; }
  header p { margin: 0; opacity: .85; }
  main { max-width: 900px; margin: 0 auto; padding: 20px; }
  .card { background: #fff; border-radius: 12px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,.06); margin-bottom: 20px; }
  textarea { width: 100%; min-height: 220px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; padding: 12px; border: 1px solid #ccc; border-radius: 8px; }
  button { background: #1a1a2e; color: #fff; border: 0; padding: 12px 22px; border-radius: 8px; font-size: 15px; cursor: pointer; margin-top: 12px; }
  button:hover { background: #2d2d4d; }
  input[type=file] { margin-top: 10px; }
  .erro { background: #fdecea; color: #c0392b; padding: 12px; border-radius: 8px; }
  .resumo { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
  .pontuacao { font-size: 40px; font-weight: 800; }
  .nivel { font-size: 18px; font-weight: 700; padding: 6px 14px; border-radius: 20px; color: #fff; }
  .contador { font-size: 14px; }
  .achado { border-left: 5px solid #ccc; padding: 12px 14px; margin: 12px 0; background: #fafafa; border-radius: 0 8px 8px 0; }
  .achado h3 { margin: 0 0 4px; font-size: 15px; }
  .achado code { background: #eee; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
  .achado pre { background: #1a1a2e; color: #e8e8e8; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
  .achado p { margin: 6px 0; font-size: 14px; }
  .ok { color: #27ae60; font-weight: 700; }
  small { color: #666; }
  footer { text-align: center; color: #888; font-size: 13px; padding: 20px; }
</style>
</head>
<body>
<header>
  <h1>🔒 Analisador de Segurança PHP</h1>
  <p>Cole o código ou envie um arquivo .php — o analisador aponta SQL Injection, XSS, RCE, LFI e mais, com a correção recomendada.</p>
</header>
<main>
  <div class="card">
    <form method="post" enctype="multipart/form-data">
      <label for="codigo"><strong>Código PHP</strong></label><br>
      <textarea name="codigo" id="codigo" placeholder="&lt;?php&#10;// cole seu código aqui..."><?= $codigo !== '' ? htmlspecialchars($codigo, ENT_QUOTES, 'UTF-8') : '' ?></textarea>
      <div>
        <label><strong>Ou envie um arquivo:</strong></label>
        <input type="file" name="arquivo" accept=".php,.txt">
      </div>
      <button type="submit">Analisar código</button>
    </form>
    <?php if ($erro): ?><p class="erro"><?= htmlspecialchars($erro) ?></p><?php endif; ?>
  </div>

  <?php if ($relatorio !== null): ?>
  <div class="card">
    <h2>Relatório — <?= htmlspecialchars($nome_arquivo) ?></h2>
    <div class="resumo">
      <span class="pontuacao"><?= $relatorio['pontuacao'] ?>/100</span>
      <span class="nivel" style="background: <?= $relatorio['nivel'] === 'SEGURO' ? '#27ae60' : ($cores['critica'] ?? '#c0392b') ?>"><?= $relatorio['nivel'] ?></span>
      <span class="contador">
        <?= $relatorio['total'] ?> achado(s) —
        <?= $relatorio['por_severidade']['critica'] ?> crítico(s),
        <?= $relatorio['por_severidade']['alta'] ?> alto(s),
        <?= $relatorio['por_severidade']['media'] ?> médio(s),
        <?= $relatorio['por_severidade']['baixa'] ?> baixo(s)
      </span>
    </div>
    <?php if ($relatorio['total'] === 0): ?>
      <p class="ok">✅ Nenhum problema encontrado. Lembre-se: isto é uma análise heurística — revise o código mesmo assim.</p>
    <?php endif; ?>
    <?php foreach ($relatorio['achados'] as $a): ?>
      <div class="achado" style="border-left-color: <?= $cores[$a['severidade']] ?>">
        <h3>[<?= strtoupper($a['severidade']) ?>] <?= htmlspecialchars($a['titulo']) ?> <code><?= $a['id'] ?></code></h3>
        <p><strong>Linha <?= $a['linha'] ?>:</strong></p>
        <pre><?= htmlspecialchars(trim($a['codigo_linha'])) ?></pre>
        <p><?= htmlspecialchars($a['descricao']) ?></p>
        <p><strong>Recomendação:</strong> <?= htmlspecialchars($a['recomendacao']) ?></p>
      </div>
    <?php endforeach; ?>
    <p><small>Análise heurística: aponta trechos suspeitos para revisão humana. Pode haver falsos positivos e problemas que o scanner não detecta.</small></p>
  </div>
  <?php endif; ?>

  <div class="card">
    <h3>Exemplos para testar</h3>
    <p>Use os arquivos <code>exemplo-vulneravel.php</code> (deve encontrar vários problemas) e <code>exemplo-seguro.php</code> (deve passar limpo) que acompanham o projeto.</p>
    <p><small>Também dá para usar no terminal: <code>php analyzer.php arquivo.php</code></small></p>
  </div>
</main>
<footer>Segurança-PHP · Analisador de Segurança PHP · feito para aprender e revisar código</footer>
</body>
</html>
