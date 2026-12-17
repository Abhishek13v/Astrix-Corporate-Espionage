import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { caseStore } from './src/server/store/caseStore.ts';
import type {
  AlertTriageStatus,
  DetectionPolicyConfig,
  SourceType,
  SuspectDisposition,
} from './src/types/forensics.ts';

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: '10mb' }));

  app.get('/api/case', (_req, res) => {
    res.json(caseStore.getSnapshot());
  });

  app.post('/api/ingest', (req, res) => {
    try {
      const { filename, content, sourceHint } = req.body as {
        filename?: string;
        content?: string;
        sourceHint?: SourceType | 'mixed';
      };

      if (!filename || typeof content !== 'string' || content.trim().length === 0) {
        res.status(400).json({ error: 'Both filename and non-empty file content are required.' });
        return;
      }

      const result = caseStore.ingestArtifact({
        filename: filename.trim(),
        content,
        sourceHint,
      });

      res.status(201).json(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to ingest artifact.';
      res.status(500).json({ error: msg });
    }
  });

  app.post('/api/artifacts/:id/verify', (req, res) => {
    try {
      const result = caseStore.verifyArtifact(req.params.id);
      res.json(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Verification failed.';
      res.status(404).json({ error: msg });
    }
  });

  app.post('/api/artifacts/:id/tamper-test', (req, res) => {
    try {
      const result = caseStore.simulateTamperTest(req.params.id);
      res.json(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Tamper simulation failed.';
      res.status(404).json({ error: msg });
    }
  });

  app.post('/api/artifacts/:id/restore', (req, res) => {
    try {
      const result = caseStore.restoreArtifact(req.params.id);
      res.json(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Restore failed.';
      res.status(404).json({ error: msg });
    }
  });

  app.patch('/api/policy', (req, res) => {
    try {
      const patch = req.body as Partial<DetectionPolicyConfig>;
      res.json(caseStore.updatePolicy(patch));
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to update policy.';
      res.status(400).json({ error: msg });
    }
  });

  app.patch('/api/alerts/:id/triage', (req, res) => {
    try {
      const { status, note } = req.body as { status?: AlertTriageStatus; note?: string };
      if (!status) {
        res.status(400).json({ error: 'Triage status is required.' });
        return;
      }
      res.json(caseStore.triageAlert(req.params.id, status, note));
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to triage alert.';
      res.status(400).json({ error: msg });
    }
  });

  app.patch('/api/suspects/:actorUser/disposition', (req, res) => {
    try {
      const { disposition } = req.body as { disposition?: SuspectDisposition };
      if (!disposition) {
        res.status(400).json({ error: 'Disposition is required.' });
        return;
      }
      res.json(caseStore.updateSuspectDisposition(req.params.actorUser, disposition));
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to update disposition.';
      res.status(400).json({ error: msg });
    }
  });

  app.patch('/api/suspects/:actorUser/note', (req, res) => {
    try {
      const { note } = req.body as { note?: string };
      res.json(caseStore.updateSuspectNote(req.params.actorUser, note ?? ''));
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Failed to save note.';
      res.status(400).json({ error: msg });
    }
  });

  app.post('/api/cases/load-sample', (req, res) => {
    const { caseId } = (req.body ?? {}) as { caseId?: string };
    res.json(caseStore.loadSampleCase(caseId));
  });

  app.post('/api/cases/reset', (_req, res) => {
    res.json(caseStore.resetCase());
  });

  app.get('/api/reports/export', (req, res) => {
    const format = req.query.format === 'json' ? 'json' : 'markdown';
    caseStore.recordExportAudit(format);
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="branch-wars-forensic-report.json"');
      res.send(JSON.stringify(caseStore.getSnapshot(), null, 2));
      return;
    }
    const md = caseStore.buildMarkdownReport();
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="branch-wars-forensic-report.md"');
    res.send(md);
  });

  app.get('/api/reports/preview', (_req, res) => {
    res.json({ markdown: caseStore.buildMarkdownReport() });
  });

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(process.cwd(), 'dist'));
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Branch Wars Forensic Desk running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
