# PERC Manager

Painel web leve para controladoras **Dell PERC H730P** (e outras da família LSI/Broadcom suportadas pelo `perccli`).
Feito para substituir o antigo *MegaRAID Storage Manager*: mostra as baias, os discos, a bateria (BBU) e os eventos da controladora, e permite as ações do dia a dia sem abrir a CLI.

![Screenshot (dados de exemplo)](docs/screenshot.png)

## Recursos

- 🗄️ **Baias SAS** com estado de cada disco: capacidade, modelo, firmware, link, temperatura e contadores Media / Other / Predictive
- 🔋 **Controladora e BBU**: firmware, link PCIe, temperatura do ROC, cache e carga da bateria
- 📜 **Eventos** da controladora com destaque para os críticos
- 💡 **Localizar disco** (piscar LED), inclusive em HBA-Mode sem SES
- 🔁 **JBOD ↔ Unconfigured Good** com confirmação por digitação (`SLOT N`)
- 📈 **Histórico** de temperatura e erros (coleta a cada 5 min, retenção de 30 dias, visões 24h / 7d / 30d)
- 🔐 **Login nativo do sistema**: Windows / Active Directory (`LogonUser`) ou Proxmox VE (`/access/ticket`)
- 👥 **Papéis estilo Proxmox**: Super Admin, Admin, Operador (leitura + LED) e Bloqueado, salvos em `roles.json`
- 🛡️ Token de sessão de 256 bits (30 min), bloqueio de 5 min após 5 falhas, log de auditoria das ações
- 🧪 **Modo demonstração** com `sample_h730p.json` quando não há controladora

Sem dependências externas: PowerShell 5.1 no Windows, Python 3 (biblioteca padrão) no Linux, HTML/JS puro no front.

## Windows

1. Copie a pasta `windows/` para `C:\PERCManager\` junto com o `perccli64.exe` (baixe no site da Dell).
2. Como Administrador:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\PERCManager\install.ps1
   ```
   Cria a tarefa agendada `PERCManager Server` (SYSTEM, no boot), a regra de firewall TCP 8730 (só sub-rede local) e o atalho na Área de Trabalho.
3. Acesse `http://<host>:8730/`.

Teste sem controladora: `powershell -File server.ps1 -Demo` (ou `-LocalOnly` para escutar só em 127.0.0.1).

Super Admins: a conta Administrador (SID -500). Contas extras pela variável de ambiente `PERC_SUPERADMINS` (ex.: `joao,maria`).

## Linux / Proxmox VE

```bash
cp linux/* /opt/perc-manager/ && cp /caminho/perccli64 /opt/perc-manager/
python3 /opt/perc-manager/server_pve.py          # porta 8730 (PERC_PORT para mudar)
```

Login com os usuários do Proxmox VE (`root@pam` é sempre Super Admin; os demais entram como Operador até serem promovidos).

## Aviso

Conversões JBOD ↔ UGood mexem na configuração da controladora. Tenha backup e confira o slot antes de confirmar.
O projeto não é afiliado à Dell nem à Broadcom.

## Licença

[MIT](LICENSE)
