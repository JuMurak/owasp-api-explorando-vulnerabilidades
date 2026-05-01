const express = require('express');
const axios = require('axios');
const db = require('../db');
const router = express.Router();
require('dotenv').config();

// Middleware para validar token chamando o auth-service
const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token não fornecido' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const response = await axios.post(`${process.env.AUTH_SERVICE_URL}/auth/verify`, { token });

    if (!response.data.valid) {
      return res.status(401).json({ error: 'Token inválido' });
    }

    req.user = response.data.user;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Falha na verificação do token' });
  }
};

// Listar produtos do usuário logado
router.get('/', verifyToken, async (req, res) => {
  try {
    // Correção OWASP API1:2023 - Broken Object Level Authorization (BOLA)
    // Antes listava todos os produtos. Agora filtra pelo usuário autenticado.
    const [rows] = await db.execute(
      'SELECT * FROM products WHERE user_id = ?',
      [req.user.id]
    );

    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Buscar produto por ID
router.get('/:id', verifyToken, async (req, res) => {
  const { id } = req.params;

  try {
    // Correção OWASP API1:2023 - BOLA
    // O usuário só consegue buscar produto que pertence a ele.
    const [rows] = await db.execute(
      'SELECT * FROM products WHERE id = ? AND user_id = ?',
      [id, req.user.id]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Produto não encontrado' });
    }

    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Criar produto
router.post('/', verifyToken, async (req, res) => {
  const { name, price } = req.body;

  if (!name || !price) {
    return res.status(400).json({ error: 'name e price são obrigatórios' });
  }

  try {
    // Correção OWASP API1:2023 - BOLA
    // Não aceito mais userId vindo do body, porque o usuário poderia informar o id de outra pessoa.
    const [result] = await db.execute(
      'INSERT INTO products (name, price, user_id) VALUES (?, ?, ?)',
      [name, price, req.user.id]
    );

    res.status(201).json({
      id: result.insertId,
      name,
      price,
      userId: req.user.id
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Atualizar produto
router.put('/:id', verifyToken, async (req, res) => {
  const { id } = req.params;
  const { name, price } = req.body;

  if (!name || !price) {
    return res.status(400).json({ error: 'name e price são obrigatórios' });
  }

  try {
    // Correção OWASP API1:2023 - BOLA
    // O UPDATE também verifica user_id para impedir alteração de produto de outro usuário.
    const [result] = await db.execute(
      'UPDATE products SET name = ?, price = ? WHERE id = ? AND user_id = ?',
      [name, price, id, req.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Produto não encontrado' });
    }

    res.json({ message: 'Produto atualizado' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Deletar produto
router.delete('/:id', verifyToken, async (req, res) => {
  const { id } = req.params;

  try {
    // Correção OWASP API1:2023 - BOLA
    // O DELETE também ficou limitado ao dono do produto.
    const [result] = await db.execute(
      'DELETE FROM products WHERE id = ? AND user_id = ?',
      [id, req.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Produto não encontrado' });
    }

    res.status(204).send();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Correção OWASP API9:2023 - Improper Inventory Management
// O endpoint /internal/debug foi removido para não expor dados internos da API.

module.exports = router;
