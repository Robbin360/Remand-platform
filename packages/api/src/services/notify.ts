import { supabase } from '../lib/supabase.js';

/**
 * Escape Telegram legacy-Markdown control characters in agent-controlled text.
 * Without this, an agent could restyle or disguise the approval message the human
 * reads (or make Telegram reject it with HTTP 400, leaving the action unnotified).
 */
export function md(value: unknown): string {
  return String(value ?? '').replace(/([_*`\[])/g, '\\$1');
}

/** Send the out-of-band approval request for a pending action to the tenant's Telegram chat. */
export async function notifyHuman(row: any): Promise<'sent' | 'unconfigured' | 'failed'> {
  if (!row.organization_id) return 'unconfigured';

  const { data: org, error } = await supabase
    .from('organizations')
    .select('telegram_chat_id, telegram_bot_token')
    .eq('id', row.organization_id)
    .maybeSingle();

  if (error) {
    console.error('Telegram org config error:', error);
    return 'failed';
  }

  // Per-tenant bot token, or the deployment-wide bot (TELEGRAM_BOT_TOKEN) posting to the tenant's own chat.
  const token = org?.telegram_bot_token ?? process.env.TELEGRAM_BOT_TOKEN;
  const chatId = org?.telegram_chat_id;
  // Sin fallback a un chat compartido: cada tenant usa su propia configuración.
  if (!token || !chatId) return 'unconfigured';

  const text =
    `🛡️ *Reins — Acción requiere aprobación*\n\n` +
    `*Agente:* ${md(row.agent_id)}\n` +
    `*Acción:* ${md(row.action_type)}\n` +
    `*Recurso:* ${md(row.target_resource)}\n` +
    `*Sensibilidad:* ${md(row.sensitivity_level)}\n` +
    `*Entorno:* ${md(row.environment)}\n` +
    `*Motivo:* ${md(row.reason ?? '—')}\n\n` +
    `_Política:_ ${md(row.decision_reason)}`;

  try {
    const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        parse_mode: 'Markdown',
        reply_markup: {
          inline_keyboard: [
            [
              { text: '✅ Aprobar', callback_data: `approve:${row.id}` },
              { text: '❌ Rechazar', callback_data: `reject:${row.id}` },
            ],
          ],
        },
      }),
    });
    if (!response.ok) {
      console.error('Telegram notify error:', response.status);
      return 'failed';
    }
    return 'sent';
  } catch (err) {
    console.error('Telegram notify error:', err);
    return 'failed';
  }
}

