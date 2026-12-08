<?php
// Exemplo VULNERÁVEL — o analisador deve encontrar vários problemas aqui.
// NÃO use este código em produção. É só para testar o scanner.

// 1. SQL Injection: consulta montada com $_GET
$id = $_GET['id'];
$resultado = mysqli_query($conexao, "SELECT * FROM usuarios WHERE id = $id");

// 2. XSS refletido: exibe dado do usuário sem escapar
$nome = $_POST['nome'];
echo "Bem-vindo, " . $nome;

// 3. RCE com eval()
$comando = $_GET['cmd'];
eval($comando);

// 4. Execução de comando do sistema
$arquivo = $_GET['arquivo'];
system("ls " . $arquivo);

// 5. LFI: include com entrada do usuário
$pagina = $_GET['pagina'];
include($pagina . ".php");

// 6. Desserialização insegura
$dados = unserialize($_COOKIE['dados']);

// 7. Hash fraco para senha
$senha = $_POST['senha'];
$hash = md5($senha);

// 8. Função mysql_* removida
$busca = $_GET['q'];
mysql_query("SELECT * FROM produtos WHERE nome LIKE '%$busca%'");

// 9. extract() com entrada do usuário
extract($_POST);

// 10. Gerador aleatório fraco para token
$token = rand(1000, 9999);
