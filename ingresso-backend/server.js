// ─── INGRESSO GLOBAL — BACKEND COMPLETO ──────────────────────────────────────
// Node.js + Express + Supabase + Mercado Pago + Resend
// Deploy: Railway.app ou Render.com (gratuito)
// ─────────────────────────────────────────────────────────────────────────────

require('dotenv').config();
const express      = require('express');
const cors         = require('cors');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');
const bcrypt       = require('bcryptjs');
const jwt          = require('jsonwebtoken');
const { Resend }   = require('resend');
const QRCode       = require('qrcode');
const { v4: uuid } = require('uuid');
const { MercadoPagoConfig, Payment, Preference } = require('mercadopago');

const app = express();

// ─── CONFIG ───────────────────────────────────────────────────────────────────
const PORT       = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'ig-secret-2025';
const FRONTEND   = process.env.FRONTEND_URL || 'https://ingressoglobal.com';

// Supabase
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// Resend (email)
const resend = new Resend(process.env.RESEND_API_KEY);

// Mercado Pago
const mpClient = new MercadoPagoConfig({
  accessToken: process.env.MP_ACCESS_TOKEN,
  options: { timeout: 5000 }
});

// ─── MIDDLEWARES ──────────────────────────────────────────────────────────────
app.use(helmet());
app.use(cors({ origin: [FRONTEND, 'http://localhost:5173'], credentials: true }));
app.use(express.json());

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 200 });
app.use('/api/', limiter);

// ─── HELPERS ──────────────────────────────────────────────────────────────────
const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Token não fornecido' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token inválido' });
  }
};

const admMiddleware = (req, res, next) => {
  authMiddleware(req, res, () => {
    if (req.user.role !== 'adm' && req.user.role !== 'produtor') {
      return res.status(403).json({ error: 'Sem permissão' });
    }
    next();
  });
};

// Gera token QR dinâmico (muda a cada 30s)
function genQRToken(ticketId) {
  const slot = Math.floor(Date.now() / 30000);
  const base = Buffer.from(`${ticketId}-${slot}-${JWT_SECRET}`).toString('base64');
  return `IG-${ticketId}-${base.slice(0, 12).toUpperCase()}-${slot % 999999}`;
}

// Valida token QR (aceita o atual e o anterior)
function validateQRToken(ticketId, token) {
  const slot = Math.floor(Date.now() / 30000);
  return [slot, slot - 1].some(s => {
    const base = Buffer.from(`${ticketId}-${s}-${JWT_SECRET}`).toString('base64');
    return token === `IG-${ticketId}-${base.slice(0, 12).toUpperCase()}-${s % 999999}`;
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE AUTENTICAÇÃO
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, cpf, password } = req.body;
    if (!name || !email || !cpf || !password)
      return res.status(400).json({ error: 'Todos os campos são obrigatórios' });

    // Valida email
    if (!/\S+@\S+\.\S+/.test(email))
      return res.status(400).json({ error: 'E-mail inválido' });

    // Verifica se já existe
    const { data: existing } = await supabase
      .from('users').select('id').eq('email', email.toLowerCase()).single();
    if (existing) return res.status(409).json({ error: 'E-mail já cadastrado' });

    const hash = await bcrypt.hash(password, 12);
    const { data: user, error } = await supabase.from('users').insert({
      id: uuid(), name, email: email.toLowerCase(), cpf, password_hash: hash,
      role: 'comprador', created_at: new Date().toISOString()
    }).select().single();

    if (error) throw error;

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data: user } = await supabase
      .from('users').select('*').eq('email', email.toLowerCase()).single();

    if (!user) return res.status(401).json({ error: 'E-mail ou senha incorretos' });
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'E-mail ou senha incorretos' });

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  const { data: user } = await supabase
    .from('users').select('id,name,email,role,cpf,created_at').eq('id', req.user.id).single();
  res.json(user);
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE EVENTOS
// ─────────────────────────────────────────────────────────────────────────────

// GET /api/events — lista pública
app.get('/api/events', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('events')
      .select(`*, ticket_types(*)`)
      .eq('status', 'ativo')
      .order('date', { ascending: true });
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/events/:id
app.get('/api/events/:id', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('events')
      .select(`*, ticket_types(*), collaborators(*)`)
      .eq('id', req.params.id).single();
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/events — criar evento (produtor/adm)
app.post('/api/events', admMiddleware, async (req, res) => {
  try {
    const { title, subtitle, date, time, venue, city, state, category,
            description, image_url, cpf_limit, pixel_id, google_tag } = req.body;

    const { data, error } = await supabase.from('events').insert({
      id: uuid(), title, subtitle, date, time, venue, city, state,
      category, description, image_url, cpf_limit: cpf_limit || 10,
      pixel_id, google_tag, status: 'rascunho',
      owner_id: req.user.id, created_at: new Date().toISOString()
    }).select().single();

    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// PUT /api/events/:id
app.put('/api/events/:id', admMiddleware, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('events').update({ ...req.body, updated_at: new Date().toISOString() })
      .eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE TIPOS DE INGRESSO
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/events/:id/ticket-types
app.post('/api/events/:eventId/ticket-types', admMiddleware, async (req, res) => {
  try {
    const { name, lote, price, capacity, cpf_limit, area_color } = req.body;
    const { data, error } = await supabase.from('ticket_types').insert({
      id: uuid(), event_id: req.params.eventId,
      name, lote, price, capacity, sold: 0,
      cpf_limit: cpf_limit || 10, area_color: area_color || 'default',
      active: true, created_at: new Date().toISOString()
    }).select().single();
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE PEDIDOS E PAGAMENTOS
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/orders — criar pedido + pagamento PIX ou cartão
app.post('/api/orders', authMiddleware, async (req, res) => {
  try {
    const { event_id, items, payment_method, buyer } = req.body;
    // items = [{ ticket_type_id, qty }]

    // Busca tipos de ingresso e valida disponibilidade
    const typeIds = items.map(i => i.ticket_type_id);
    const { data: types } = await supabase
      .from('ticket_types').select('*').in('id', typeIds);

    let subtotal = 0;
    for (const item of items) {
      const t = types.find(x => x.id === item.ticket_type_id);
      if (!t) return res.status(400).json({ error: 'Tipo de ingresso não encontrado' });
      if (t.capacity - t.sold < item.qty)
        return res.status(400).json({ error: `${t.name}: sem disponibilidade suficiente` });

      // Verifica limite por CPF
      if (t.cpf_limit) {
        const { count } = await supabase.from('tickets')
          .select('*', { count: 'exact', head: true })
          .eq('ticket_type_id', t.id)
          .eq('buyer_cpf', buyer.cpf)
          .neq('status', 'reembolsado');
        if ((count || 0) + item.qty > t.cpf_limit)
          return res.status(400).json({ error: `Limite de ${t.cpf_limit} ingressos por CPF para ${t.name}` });
      }
      subtotal += t.price * item.qty;
    }

    const service_fee = subtotal * 0.10;
    const proc_fee   = subtotal * 0.03;
    const total      = subtotal + service_fee + proc_fee;
    const orderId    = uuid();

    // Cria pedido no banco
    const { data: order, error: oErr } = await supabase.from('orders').insert({
      id: orderId, event_id, user_id: req.user.id,
      buyer_name: buyer.name, buyer_email: buyer.email, buyer_cpf: buyer.cpf,
      subtotal, service_fee, proc_fee, total,
      payment_method, status: 'pendente',
      created_at: new Date().toISOString()
    }).select().single();
    if (oErr) throw oErr;

    // Salva itens do pedido
    await supabase.from('order_items').insert(
      items.map(i => ({
        id: uuid(), order_id: orderId,
        ticket_type_id: i.ticket_type_id, qty: i.qty
      }))
    );

    let paymentData = {};

    if (payment_method === 'pix') {
      // Cria cobrança PIX no Mercado Pago
      const payment = new Payment(mpClient);
      const mp = await payment.create({ body: {
        transaction_amount: total,
        description: `Ingresso Global — Pedido ${orderId.slice(0, 8)}`,
        payment_method_id: 'pix',
        payer: { email: buyer.email, first_name: buyer.name.split(' ')[0] },
        external_reference: orderId,
        notification_url: `${process.env.API_URL}/api/webhooks/mercadopago`
      }});

      paymentData = {
        mp_payment_id: mp.id,
        pix_code: mp.point_of_interaction?.transaction_data?.qr_code,
        pix_qr_base64: mp.point_of_interaction?.transaction_data?.qr_code_base64,
        expires_at: mp.date_of_expiration
      };

      await supabase.from('orders').update({
        mp_payment_id: String(mp.id)
      }).eq('id', orderId);
    }

    if (payment_method === 'cartao') {
      // Cria preferência de pagamento (checkout transparente)
      const pref = new Preference(mpClient);
      const p = await pref.create({ body: {
        items: [{ title: `Pedido ${orderId.slice(0, 8)}`, quantity: 1, unit_price: total }],
        payer: { email: buyer.email },
        external_reference: orderId,
        notification_url: `${process.env.API_URL}/api/webhooks/mercadopago`,
        back_urls: {
          success: `${FRONTEND}/sucesso`,
          failure: `${FRONTEND}/falha`,
          pending: `${FRONTEND}/pendente`
        }
      }});
      paymentData = { preference_id: p.id, init_point: p.init_point };
    }

    res.json({ order_id: orderId, total, subtotal, service_fee, proc_fee, ...paymentData });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message });
  }
});

// POST /api/webhooks/mercadopago — callback de pagamento aprovado
app.post('/api/webhooks/mercadopago', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
    if (body.type !== 'payment') return res.sendStatus(200);

    const payment = new Payment(mpClient);
    const mp = await payment.get({ id: body.data.id });

    if (mp.status !== 'approved') return res.sendStatus(200);

    const orderId = mp.external_reference;
    const { data: order } = await supabase.from('orders')
      .select('*, order_items(*, ticket_types(*))')
      .eq('id', orderId).single();

    if (!order || order.status === 'aprovado') return res.sendStatus(200);

    // Aprova pedido
    await supabase.from('orders').update({
      status: 'aprovado',
      mp_payment_id: String(mp.id),
      approved_at: new Date().toISOString()
    }).eq('id', orderId);

    // Cria os ingressos
    const tickets = [];
    for (const item of order.order_items) {
      const t = item.ticket_types;
      for (let i = 0; i < item.qty; i++) {
        const ticketId = uuid();
        const qrToken = genQRToken(ticketId);
        tickets.push({
          id: ticketId, order_id: orderId, event_id: order.event_id,
          ticket_type_id: item.ticket_type_id,
          buyer_name: order.buyer_name, buyer_email: order.buyer_email,
          buyer_cpf: order.buyer_cpf,
          valor: t.price === 0 ? 'Grátis' : `R$ ${t.price}`,
          status: 'ativo', used: false,
          created_at: new Date().toISOString()
        });
      }
      // Atualiza contagem de vendidos
      await supabase.from('ticket_types')
        .update({ sold: t.sold + item.qty })
        .eq('id', t.id);
    }

    await supabase.from('tickets').insert(tickets);

    // Envia e-mail de confirmação
    await sendConfirmationEmail(order, tickets);

    res.sendStatus(200);
  } catch (e) {
    console.error('Webhook error:', e);
    res.sendStatus(500);
  }
});

// POST /api/orders/:id/confirm-pix — simula confirmação PIX (dev/teste)
app.post('/api/orders/:id/confirm-pix', authMiddleware, async (req, res) => {
  try {
    const { data: order } = await supabase.from('orders')
      .select('*, order_items(*, ticket_types(*))')
      .eq('id', req.params.id).single();

    if (!order) return res.status(404).json({ error: 'Pedido não encontrado' });
    if (order.status === 'aprovado') return res.json({ message: 'Já aprovado' });

    await supabase.from('orders').update({ status: 'aprovado', approved_at: new Date().toISOString() }).eq('id', order.id);

    const tickets = [];
    for (const item of order.order_items) {
      const t = item.ticket_types;
      for (let i = 0; i < item.qty; i++) {
        const ticketId = uuid();
        tickets.push({
          id: ticketId, order_id: order.id, event_id: order.event_id,
          ticket_type_id: item.ticket_type_id,
          buyer_name: order.buyer_name, buyer_email: order.buyer_email,
          buyer_cpf: order.buyer_cpf,
          valor: t.price === 0 ? 'Grátis' : `R$ ${t.price}`,
          status: 'ativo', used: false, created_at: new Date().toISOString()
        });
      }
      await supabase.from('ticket_types').update({ sold: t.sold + item.qty }).eq('id', t.id);
    }

    await supabase.from('tickets').insert(tickets);
    await sendConfirmationEmail(order, tickets);

    res.json({ ok: true, tickets: tickets.map(t => t.id) });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE INGRESSOS
// ─────────────────────────────────────────────────────────────────────────────

// GET /api/tickets/mine — ingressos do usuário logado
app.get('/api/tickets/mine', authMiddleware, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('tickets')
      .select(`*, ticket_types(name, area_color, lote), events(title, date, time, venue, city, image_url, color)`)
      .eq('buyer_email', req.user.email)
      .neq('status', 'reembolsado')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/tickets/:id/qr — gera QR code dinâmico
app.get('/api/tickets/:id/qr', authMiddleware, async (req, res) => {
  try {
    const { data: ticket } = await supabase.from('tickets')
      .select('*').eq('id', req.params.id).single();

    if (!ticket) return res.status(404).json({ error: 'Ingresso não encontrado' });
    if (ticket.buyer_email !== req.user.email && req.user.role === 'comprador')
      return res.status(403).json({ error: 'Sem permissão' });

    const token = genQRToken(ticket.id);
    const qrDataUrl = await QRCode.toDataURL(token, { width: 300, margin: 2 });

    res.json({ token, qr_base64: qrDataUrl, expires_in: 30 - (Date.now() / 1000 % 30) });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/tickets/validate — scanner valida QR
app.post('/api/tickets/validate', admMiddleware, async (req, res) => {
  try {
    const { token, event_id } = req.body;

    // Extrai ticket ID do token
    const parts = token.split('-');
    if (parts.length < 2) return res.status(400).json({ valid: false, message: 'Token inválido' });
    const ticketId = parts[1];

    const { data: ticket } = await supabase.from('tickets')
      .select(`*, ticket_types(name, area_color), events(title)`)
      .eq('id', ticketId).single();

    if (!ticket) return res.json({ valid: false, status: 'invalid', message: 'Ingresso não encontrado' });
    if (ticket.used) return res.json({ valid: false, status: 'used', message: 'Ingresso já utilizado', ticket });
    if (ticket.status === 'reembolsado') return res.json({ valid: false, status: 'refunded', message: 'Ingresso reembolsado' });
    if (!validateQRToken(ticketId, token)) return res.json({ valid: false, status: 'invalid', message: 'QR Code inválido ou expirado' });

    // Marca como usado
    await supabase.from('tickets').update({
      used: true, used_at: new Date().toISOString(),
      validated_by: req.user.id
    }).eq('id', ticketId);

    res.json({ valid: true, status: 'valid', message: 'Entrada liberada', ticket });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/tickets/:id/refund — reembolso
app.post('/api/tickets/:id/refund', admMiddleware, async (req, res) => {
  try {
    const { data: ticket } = await supabase.from('tickets').select('*').eq('id', req.params.id).single();
    if (!ticket) return res.status(404).json({ error: 'Ingresso não encontrado' });
    if (ticket.used) return res.status(400).json({ error: 'Ingresso já utilizado, não pode ser reembolsado' });

    await supabase.from('tickets').update({ status: 'reembolsado', refunded_at: new Date().toISOString() }).eq('id', req.params.id);

    // Decrementa sold
    const { data: tt } = await supabase.from('ticket_types').select('sold').eq('id', ticket.ticket_type_id).single();
    await supabase.from('ticket_types').update({ sold: Math.max(0, tt.sold - 1) }).eq('id', ticket.ticket_type_id);

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/tickets/:id/transfer — transferência entre usuários
app.post('/api/tickets/:id/transfer', authMiddleware, async (req, res) => {
  try {
    const { to_name, to_email } = req.body;
    const { data: ticket } = await supabase.from('tickets').select('*').eq('id', req.params.id).single();

    if (!ticket) return res.status(404).json({ error: 'Ingresso não encontrado' });
    if (ticket.buyer_email !== req.user.email) return res.status(403).json({ error: 'Sem permissão' });
    if (ticket.used) return res.status(400).json({ error: 'Ingresso já utilizado' });

    await supabase.from('tickets').update({
      buyer_name: to_name, buyer_email: to_email,
      transferred_from: ticket.buyer_email,
      transferred_at: new Date().toISOString()
    }).eq('id', req.params.id);

    // Envia e-mail para o novo titular
    await resend.emails.send({
      from: 'Ingresso Global <noreply@ingressoglobal.com>',
      to: to_email,
      subject: 'Você recebeu um ingresso!',
      html: `<h2>Olá ${to_name}!</h2><p>${ticket.buyer_name} transferiu um ingresso para você.</p><p>Acesse <a href="${FRONTEND}">ingressoglobal.com</a> para ver seus ingressos.</p>`
    });

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/tickets/cortesia — enviar cortesia (adm)
app.post('/api/tickets/cortesia', admMiddleware, async (req, res) => {
  try {
    const { event_id, ticket_type_id, to_name, to_email, note } = req.body;

    const { data: tt } = await supabase.from('ticket_types').select('*').eq('id', ticket_type_id).single();
    if (!tt) return res.status(404).json({ error: 'Tipo de ingresso não encontrado' });

    const ticketId = uuid();
    const { data: ticket } = await supabase.from('tickets').insert({
      id: ticketId, order_id: null, event_id,
      ticket_type_id, buyer_name: to_name, buyer_email: to_email,
      buyer_cpf: '', valor: 'Grátis (Cortesia)', status: 'ativo',
      used: false, is_cortesia: true, cortesia_note: note || '',
      created_at: new Date().toISOString()
    }).select().single();

    // E-mail de cortesia
    await resend.emails.send({
      from: 'Ingresso Global <noreply@ingressoglobal.com>',
      to: to_email,
      subject: '🎟 Você recebeu um ingresso cortesia!',
      html: emailCortesiaHTML(to_name, tt.name, ticketId)
    });

    res.json(ticket);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE RELATÓRIOS
// ─────────────────────────────────────────────────────────────────────────────

// GET /api/reports/sales/:eventId — relatório de vendas
app.get('/api/reports/sales/:eventId', admMiddleware, async (req, res) => {
  try {
    const { eventId } = req.params;
    const { days = 30 } = req.query;
    const isAdm = req.user.role === 'adm';

    const since = new Date();
    since.setDate(since.getDate() - parseInt(days));

    // Vendas diárias
    const { data: orders } = await supabase
      .from('orders')
      .select('created_at, total, subtotal, service_fee, proc_fee, status')
      .eq('event_id', eventId)
      .eq('status', 'aprovado')
      .gte('created_at', since.toISOString());

    // Por tipo de ingresso
    const { data: types } = await supabase
      .from('ticket_types')
      .select('*')
      .eq('event_id', eventId);

    // Total geral
    const total_revenue = orders.reduce((s, o) => s + (isAdm ? o.total : o.subtotal), 0);
    const total_tickets = await supabase.from('tickets').select('*', { count: 'exact', head: true }).eq('event_id', eventId).neq('status', 'reembolsado');
    const validated = await supabase.from('tickets').select('*', { count: 'exact', head: true }).eq('event_id', eventId).eq('used', true);

    res.json({
      total_revenue: isAdm ? total_revenue : orders.reduce((s, o) => s + o.subtotal, 0),
      total_orders: orders.length,
      total_tickets: total_tickets.count || 0,
      validated: validated.count || 0,
      ticket_medium: total_tickets.count > 0 ? (total_revenue / total_tickets.count).toFixed(2) : 0,
      show_fees: isAdm,
      ticket_types: types,
      orders_raw: orders
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/reports/attendees/:eventId — lista de participantes
app.get('/api/reports/attendees/:eventId', admMiddleware, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('tickets')
      .select(`*, ticket_types(name, area_color, lote)`)
      .eq('event_id', req.params.eventId)
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// GET /api/reports/financial — painel financeiro (adm)
app.get('/api/reports/financial', admMiddleware, async (req, res) => {
  try {
    const { data: orders } = await supabase
      .from('orders').select('total, subtotal, service_fee, proc_fee, status, approved_at')
      .eq('status', 'aprovado');

    const bruto = orders.reduce((s, o) => s + o.total, 0);
    const liquido = orders.reduce((s, o) => s + o.subtotal, 0);
    const taxa_ig = orders.reduce((s, o) => s + o.service_fee, 0);
    const taxa_proc = orders.reduce((s, o) => s + o.proc_fee, 0);

    const { data: withdrawals } = await supabase
      .from('withdrawals').select('*').order('created_at', { ascending: false });

    const repassado = withdrawals.filter(w => w.status === 'pago').reduce((s, w) => s + w.amount, 0);

    res.json({ bruto, liquido, taxa_ig, taxa_proc, repassado, disponivel: liquido - repassado, withdrawals });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// POST /api/reports/financial/withdraw — solicitar repasse
app.post('/api/reports/financial/withdraw', admMiddleware, async (req, res) => {
  try {
    const { amount, bank, agency, account, pix_key } = req.body;
    const { data, error } = await supabase.from('withdrawals').insert({
      id: uuid(), requested_by: req.user.id,
      amount, bank, agency, account, pix_key,
      status: 'pendente', created_at: new Date().toISOString()
    }).select().single();
    if (error) throw error;

    // Avisa o adm por e-mail
    await resend.emails.send({
      from: 'Sistema <noreply@ingressoglobal.com>',
      to: 'oleoneves@gmail.com',
      subject: `💸 Solicitação de repasse — R$ ${amount}`,
      html: `<p>Nova solicitação de repasse de R$ ${amount} solicitada por ${req.user.name}.</p><p>Banco: ${bank} | Ag: ${agency} | Conta: ${account}</p>`
    });

    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ROTAS DE COLABORADORES
// ─────────────────────────────────────────────────────────────────────────────

// GET /api/events/:id/collaborators
app.get('/api/events/:id/collaborators', admMiddleware, async (req, res) => {
  const { data } = await supabase.from('collaborators').select('*').eq('event_id', req.params.id);
  res.json(data);
});

// POST /api/events/:id/collaborators
app.post('/api/events/:id/collaborators', admMiddleware, async (req, res) => {
  try {
    const { email, role } = req.body;
    const { data, error } = await supabase.from('collaborators').insert({
      id: uuid(), event_id: req.params.id, email, role, status: 'pendente',
      invited_by: req.user.id, created_at: new Date().toISOString()
    }).select().single();
    if (error) throw error;

    await resend.emails.send({
      from: 'Ingresso Global <noreply@ingressoglobal.com>',
      to: email,
      subject: `Convite para colaborar — ${role}`,
      html: `<p>Você foi convidado como <strong>${role}</strong> no Ingresso Global.</p><p>Acesse: <a href="${FRONTEND}">${FRONTEND}</a></p>`
    });

    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// DELETE /api/collaborators/:id
app.delete('/api/collaborators/:id', admMiddleware, async (req, res) => {
  await supabase.from('collaborators').delete().eq('id', req.params.id);
  res.json({ ok: true });
});

// ─────────────────────────────────────────────────────────────────────────────
// E-MAIL PARA PARTICIPANTES
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/email/campaign
app.post('/api/email/campaign', admMiddleware, async (req, res) => {
  try {
    const { event_id, subject, body, type } = req.body;

    const { data: tickets } = await supabase.from('tickets')
      .select('buyer_name, buyer_email')
      .eq('event_id', event_id)
      .neq('status', 'reembolsado');

    const unique = [...new Map(tickets.map(t => [t.buyer_email, t])).values()];
    let sent = 0;

    for (const t of unique) {
      if (!t.buyer_email) continue;
      const personalBody = body.replace(/{NOME}/g, t.buyer_name);
      await resend.emails.send({
        from: 'Ingresso Global <noreply@ingressoglobal.com>',
        to: t.buyer_email,
        subject,
        html: `<div style="font-family:Arial;max-width:600px;margin:0 auto"><p>${personalBody.replace(/\n/g, '<br/>')}</p><hr/><p style="font-size:11px;color:#999">Ingresso Global LTDA — <a href="${FRONTEND}/lgpd">Descadastrar</a></p></div>`
      });
      sent++;
    }

    res.json({ ok: true, sent });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// HELPERS DE EMAIL
// ─────────────────────────────────────────────────────────────────────────────

async function sendConfirmationEmail(order, tickets) {
  try {
    await resend.emails.send({
      from: 'Ingresso Global <noreply@ingressoglobal.com>',
      to: order.buyer_email,
      subject: `✅ Pagamento confirmado — ${tickets.length} ingresso${tickets.length > 1 ? 's' : ''}`,
      html: emailConfirmacaoHTML(order, tickets)
    });
  } catch (e) {
    console.error('Email error:', e);
  }
}

function emailConfirmacaoHTML(order, tickets) {
  return `
  <div style="font-family:Arial,sans-serif;background:#0d1b2e;color:#f0f4f8;max-width:600px;margin:0 auto;padding:32px">
    <div style="text-align:center;margin-bottom:32px">
      <h1 style="color:#fff;font-size:28px;margin:0">ingresso<span style="color:#06b6d4">global</span></h1>
    </div>
    <div style="background:#112240;border-radius:12px;padding:24px;margin-bottom:20px">
      <h2 style="color:#22c55e;margin:0 0 8px">✅ Pagamento Confirmado!</h2>
      <p style="color:#94a3b8;margin:0">Pedido #${order.id.slice(0, 8).toUpperCase()}</p>
    </div>
    <div style="background:#1a2f4a;border-radius:12px;padding:20px;margin-bottom:20px">
      <p style="margin:0 0 6px;color:#94a3b8;font-size:12px">COMPRADOR</p>
      <p style="margin:0;font-weight:700">${order.buyer_name}</p>
      <p style="margin:4px 0 0;color:#94a3b8;font-size:13px">${order.buyer_email}</p>
    </div>
    <div style="background:#1a2f4a;border-radius:12px;padding:20px;margin-bottom:20px">
      <table style="width:100%;border-collapse:collapse">
        <tr><td style="color:#94a3b8;font-size:12px;padding:4px 0">Subtotal</td><td style="text-align:right;padding:4px 0">R$ ${order.subtotal.toFixed(2)}</td></tr>
        <tr><td style="color:#94a3b8;font-size:12px;padding:4px 0">Taxas</td><td style="text-align:right;padding:4px 0;color:#94a3b8">R$ ${(order.service_fee + order.proc_fee).toFixed(2)}</td></tr>
        <tr style="border-top:1px solid #2a4065"><td style="font-weight:700;padding:8px 0 0;color:#f59e0b">Total</td><td style="text-align:right;font-weight:700;padding:8px 0 0;color:#f59e0b">R$ ${order.total.toFixed(2)}</td></tr>
      </table>
    </div>
    <div style="text-align:center;margin:28px 0">
      <a href="${FRONTEND}/meus-ingressos" style="background:linear-gradient(135deg,#06b6d4,#3b82f6);color:#000;text-decoration:none;padding:14px 32px;border-radius:30px;font-weight:700;font-size:15px">Ver meus ingressos →</a>
    </div>
    <p style="color:#4a6080;font-size:11px;text-align:center">INGRESSO GLOBAL LTDA — CNPJ 52.918.435/0001-13<br/>Alameda Rio Negro, 503, Alphaville, São Paulo - SP</p>
  </div>`;
}

function emailCortesiaHTML(name, ticketType, ticketId) {
  return `
  <div style="font-family:Arial;background:#0d1b2e;color:#f0f4f8;max-width:600px;margin:0 auto;padding:32px">
    <h1 style="color:#fff">ingresso<span style="color:#06b6d4">global</span></h1>
    <h2 style="color:#f59e0b">🎟 Olá ${name}, você recebeu um ingresso cortesia!</h2>
    <p>Tipo: <strong>${ticketType}</strong></p>
    <p>Acesse <a href="${FRONTEND}/meus-ingressos" style="color:#06b6d4">ingressoglobal.com</a> para ver seu QR Code.</p>
    <p style="color:#4a6080;font-size:11px">INGRESSO GLOBAL LTDA — CNPJ 52.918.435/0001-13</p>
  </div>`;
}

// ─── HEALTH CHECK ─────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => res.json({ ok: true, env: process.env.NODE_ENV }));

app.listen(PORT, () => console.log(`\n🎪 Ingresso Global API rodando na porta ${PORT}\n`));
