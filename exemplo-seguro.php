<?php
// Exemplo SEGURO — o analisador deve passar limpo aqui.

// 1. SQL com prepared statement (PDO)
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$stmt = $pdo->prepare("SELECT * FROM usuarios WHERE id = :id");
$stmt->execute(['id' => $id]);

// 2. XSS evitado: saída escapada
$nome = filter_input(INPUT_POST, 'nome', FILTER_SANITIZE_SPECIAL_CHARS);
echo "Bem-vindo, " . htmlspecialchars($nome, ENT_QUOTES, 'UTF-8');

// 3. Senha com hash seguro
$senha = $_POST['senha'];
$hash = password_hash($senha, PASSWORD_DEFAULT);

// 4. Token aleatório seguro
$token = bin2hex(random_bytes(16));

// 5. Include com allowlist fixa
$paginas = ['home' => 'home.php', 'contato' => 'contato.php'];
$pagina = $_GET['pagina'] ?? 'home';
if (isset($paginas[$pagina])) {
    include($paginas[$pagina]);
}
