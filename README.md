# Prumo — núcleo offline de mapeamento

Candidato a uma edição pública independente, derivada do núcleo do Prumo 4.7.0.
Esta é uma edição reduzida para revisão, não uma substituição da versão privada.

## Experimente

Requer Python 3.10+; não instala pacotes nem usa serviços externos.
O exemplo de conciliação é fictício. Execute da raiz:

```sh
python3 scripts/validate_process.py exemplos/process-data.json
python3 scripts/build_bpmn.py exemplos/process-data.json saida
python3 scripts/build_docx.py exemplos/process-data.json saida/processo.docx
python3 scripts/build_xlsx.py exemplos/process-data.json saida/processo.xlsx
python3 scripts/analises_gestao.py exemplos/process-data.json saida
```

Use o exemplo como referência para preparar o JSON do seu processo. Não trate
o mascaramento automático como garantia de anonimização. Revise a entrada e
as exportações antes de compartilhá-las.

## Escopo

Inclui validação, fluxos BPMN, Word, Excel e análises de gestão. Não inclui
o painel interativo, o Studio AI, integrações externas ou conteúdo de projetos
existentes. Nenhum histórico Git foi copiado.

Licença de distribuição da edição pública: a definir pelo titular.
