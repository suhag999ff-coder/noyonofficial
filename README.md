# 🎯 JXE BIND TOOL — Web Panel

A professional web-based Garena/Free Fire account bind manager.
All operations run **server-side** via Flask. Deployable to **Vercel** in 1 click.

## 🚀 Deploy to Vercel

### Method 1 — GitHub + Vercel (Recommended)

1. Upload all files to a GitHub repo (keep the file structure above intact)
2. Go to [vercel.com/new](https://vercel.com/new) → Import your repo
3. Vercel auto-detects Flask via `vercel.json`
4. Click **Deploy** → done ✅

### Method 2 — Vercel CLI

```bash
npm i -g vercel
vercel login
vercel --prod