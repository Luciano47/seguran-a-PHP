#!/bin/bash
# Testes do Analisador de Segurança PHP.
# Uso: bash test.sh
set -u
cd "$(dirname "$0")"

falhas=0

echo "== Teste 1: exemplo vulnerável deve encontrar problemas =="
saida=$(php analyzer.php exemplo-vulneravel.php)
echo "$saida" | grep -E "^Achados:" 
total=$(echo "$saida" | grep -oP '^Achados: \K[0-9]+')
if [ "$total" -ge 10 ]; then echo "OK: $total achados (>= 10 esperados)"; else echo "FALHOU: só $total achados"; falhas=$((falhas+1)); fi
echo "$saida" | grep -q "Nível de risco: CRÍTICO" && echo "OK: nível CRÍTICO" || { echo "FALHOU: nível não é CRÍTICO"; falhas=$((falhas+1)); }
for regra in RCE-EVAL SQLI-QUERY XSS-ECHO LFI-INCLUDE UNSERIALIZE WEAK-HASH; do
  echo "$saida" | grep -q "$regra" && echo "OK: $regra detectado" || { echo "FALHOU: $regra não detectado"; falhas=$((falhas+1)); }
done

echo ""
echo "== Teste 2: exemplo seguro deve passar limpo =="
saida=$(php analyzer.php exemplo-seguro.php)
echo "$saida" | grep -E "^Achados:"
total=$(echo "$saida" | grep -oP '^Achados: \K[0-9]+')
if [ "$total" -eq 0 ]; then echo "OK: 0 achados"; else echo "FALHOU: $total achados no exemplo seguro"; falhas=$((falhas+1)); fi
echo "$saida" | grep -q "Nível de risco: SEGURO" && echo "OK: nível SEGURO" || { echo "FALHOU: nível não é SEGURO"; falhas=$((falhas+1)); }

echo ""
echo "== Teste 3: saída JSON válida =="
php analyzer.php exemplo-vulneravel.php --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['total']>=10, d['total']; print('OK: JSON válido, total =', d['total'])" || falhas=$((falhas+1))

echo ""
echo "== Teste 4: sintaxe dos arquivos PHP =="
for f in analyzer.php index.php exemplo-vulneravel.php exemplo-seguro.php; do
  php -l "$f" | grep -q "No syntax errors" && echo "OK: $f" || { echo "FALHOU: $f"; falhas=$((falhas+1)); }
done

echo ""
if [ "$falhas" -eq 0 ]; then echo "TODOS OS TESTES PASSARAM"; else echo "$falhas FALHA(S)"; fi
exit "$falhas"
