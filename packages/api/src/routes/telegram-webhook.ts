import { Router, Request, Response } from 'express';
import { supabase } from '../lib/supabase.js';
import { logAudit } from '../services/audit.js';
import { keysEqual } from '../lib/keys.js';
import { expireActionIfNeeded } from '../services/action-expiry.js';

const router = Router();

async function answerCallback(callbackId: string, text: string, token?: string | null): Promise<void> {
  const botToken = token ?? process.env.TELEGRAM_BOT_TOKEN;
  if (!botToken) return;
  try {
    const url = new URL(`https://api.telegram.org/bot${botToken}/answerCallbackQuery`);
    url.searchParams.set('callback_query_id', callbackId);
    url.searchParams.set('text', text);
    await fetch(url, { signal: AbortSignal.timeout(10000) });
  } catch {
    // La UX de Telegram no debe romper la decisión.
  }
}

/**
 * Removes the inline keyboard after a decision. Telegram keeps the buttons clickable
 * unless the reply markup is removed, which previously allowed repeated presses.
 * A failure here must not affect the already persisted approval/rejection.
 */
async function removeInlineButtons(
  token: string | null | undefined,
  chatId: string | number,
  messageId: string | number
): Promise<void> {
  const botToken = token ?? process.env.TELEGRAM_BOT_TOKEN;
  if (!botToken) return;
  try {
    const url = new URL(`https://api.telegram.org/bot${botToken}/editMessageReplyMarkup`);
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        message_id: messageId,
        reply_markup: null,
      }),
      signal: AbortSignal.timeout(10000),
    });
  } catch (error) {
    // Approval is already committed at this point: log and continue.
    console.error('Telegram editMessageReplyMarkup failed:', error);
  }
}

async function editDecisionMessage(
  token: string | null | undefined,
  chatId: string | number,
  messageId: string | number,
  text: string
): Promise<void> {
  const botToken = token ?? process.env.TELEGRAM_BOT_TOKEN;
  if (!botToken) return;
  try {
    await fetch(`https://api.telegram.org/bot${botToken}/editMessageText`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        message_id: messageId,
        text,
        parse_mode: 'Markdown',
        reply_markup: { inline_keyboard: [] }, // quita los botones
      }),
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    // Ídem: no afecta la decisión ya persistida.
  }
}

function decisionText(status: string, decidedBy: string, row: any): string {
  const label = status === 'approved' ? 'APROBADA ✅' : status === 'rejected' ? 'RECHAZADA ❌' : status.toUpperCase();
  return (
    `🛡️ *Reins — Acción ${label}*\n\n` +
    `*Agente:* ${row.agent_id}\n` +
    `*Acción:* ${row.action_type}\n` +
    `*Recurso:* ${row.target_resource}\n` +
    `*Sensibilidad:* ${row.sensitivity_level}\n\n` +
    `_Decisión: ${status} por ${decidedBy}_`
  );
}

async function auditRejection(
  organizationId: string | null,
  requestId: string,
  reason: 'foreign_chat' | 'not_pending' | 'expired' | 'not_found' | 'invalid_callback' | 'not_allowlisted',
  actor: string,
  extra: Record<string, unknown> = {}
): Promise<void> {
  await logAudit(
    'approval.rejected',
    'action_request',
    requestId,
    actor,
    // A refused callback proves nothing about who pressed the button.
    'unverified',
    { reason, ...extra },
    organizationId
  );
}

router.post('/', async (req: Request, res: Response) => {
  // Validación de origen: solo Telegram conoce el secreto.
  // Fail-closed: si la variable no está configurada, se rechaza todo.
  const secret = process.env.TELEGRAM_WEBHOOK_SECRET;
  const providedHeader = req.headers['x-telegram-bot-api-secret-token'];
  const provided = Array.isArray(providedHeader) ? providedHeader[0] : providedHeader;
  if (!secret || !keysEqual(provided, secret)) {
    console.error('Webhook rechazado: secreto inválido o ausente');
    res.sendStatus(401);
    return;
  }

  const update = req.body;

  // Respondemos rápido a Telegram para evitar reintentos
  res.sendStatus(200);

  const callback = update?.callback_query;
  if (!callback) return;

  const callbackId = callback.id;
  const [action, requestId] = (callback.data ?? '').split(':');
  const decidedBy = `telegram_user_${callback.from?.id ?? 'unknown'}`;
  const chatId = callback.message?.chat?.id;
  const messageId = callback.message?.message_id;
  const globalToken = process.env.TELEGRAM_BOT_TOKEN;

  if (!action || !requestId || !chatId) {
    await answerCallback(callbackId, 'Callback inválido', globalToken);
    return;
  }

  if (action !== 'approve' && action !== 'reject') {
    await answerCallback(callbackId, 'Acción desconocida', globalToken);
    return;
  }

  // El chat debe estar asociado a una organización activa (no tombstoneada).
  const { data: org, error: orgError } = await supabase
    .from('organizations')
    .select('id, telegram_bot_token')
    .eq('telegram_chat_id', String(chatId))
    .is('deleted_at', null)
    .maybeSingle();

  if (orgError || !org) {
    console.error('Webhook rechazado: chat no asociado a una organización');
    await answerCallback(callbackId, 'Chat no autorizado', globalToken);
    await auditRejection(null, requestId, 'foreign_chat', decidedBy, { chatId });
    return;
  }

  const token = org.telegram_bot_token ?? globalToken;

  // Approver allowlist: being a member of the bound chat is not enough. The Telegram
  // user_id (set by Telegram, not by the agent) must be an active approver of this tenant.
  const telegramUserId = Number(callback.from?.id);
  const { data: approverRow } = Number.isSafeInteger(telegramUserId) && telegramUserId > 0
    ? await supabase
        .from('telegram_approvers')
        .select('telegram_user_id')
        .eq('organization_id', org.id)
        .eq('telegram_user_id', telegramUserId)
        .is('revoked_at', null)
        .maybeSingle()
    : { data: null };
  if (!approverRow) {
    console.error('Webhook rechazado: usuario de Telegram fuera del allowlist de aprobadores');
    await answerCallback(callbackId, 'No estás autorizado para aprobar en esta organización', token);
    await auditRejection(org.id, requestId, 'not_allowlisted', decidedBy, { telegram_user_id: callback.from?.id ?? null });
    return;
  }

  const { data: found, error: findError } = await supabase
    .from('action_requests')
    .select('*')
    .eq('id', requestId)
    .eq('organization_id', org.id)
    .single();

  if (findError || !found) {
    await answerCallback(callbackId, 'Acción no encontrada', token);
    await auditRejection(org.id, requestId, 'not_found', decidedBy);
    return;
  }

  const existing = await expireActionIfNeeded(found);

  if (existing.status === 'expired') {
    await answerCallback(callbackId, 'Acción expirada', token);
    await auditRejection(org.id, requestId, 'expired', decidedBy, { expires_at: existing.expires_at });
    if (messageId) await editDecisionMessage(token, chatId, messageId, decisionText('expired', decidedBy, existing));
    return;
  }

  // Ya decidida: no auditar action.decided ni mutar, pero sí cerrar el callback y el mensaje.
  if (existing.status !== 'pending') {
    await answerCallback(callbackId, `Acción ya ${existing.status}`, token);
    await auditRejection(org.id, requestId, 'not_pending', decidedBy, { status: existing.status });
    if (messageId) await editDecisionMessage(token, chatId, messageId, decisionText(existing.status, decidedBy, existing));
    return;
  }

  const status = action === 'approve' ? 'approved' : 'rejected';
  const { data: row, error } = await supabase
    .from('action_requests')
    .update({
      status,
      decision_by: decidedBy,
      decision_reason: action === 'approve' ? 'Approved via Telegram' : 'Rejected via Telegram',
      decided_at: new Date().toISOString(),
    })
    .eq('id', requestId)
    .eq('organization_id', org.id)
    .eq('status', 'pending')
    .select()
    .single();

  // 0 filas: otra decisión ganó la carrera. No auditar action.decided ni mutar.
  if (error || !row) {
    await answerCallback(callbackId, 'Otra decisión ganó', token);
    await auditRejection(org.id, requestId, 'not_pending', decidedBy, { race: true });
    return;
  }

  await answerCallback(callbackId, status === 'approved' ? 'Acción aprobada' : 'Acción rechazada', token);
  if (messageId) await removeInlineButtons(token, chatId, messageId);
  if (messageId) await editDecisionMessage(token, chatId, messageId, decisionText(status, decidedBy, row));

  await logAudit(
    'action.decided',
    'action_request',
    row.id,
    decidedBy,
    'human',
    {
      status,
      action_type: row.action_type,
      target_resource: row.target_resource,
      auth: 'telegram_allowlist',
      telegram_user_id: telegramUserId,
    },
    org.id
  );
});

export { router as telegramWebhookRouter };
