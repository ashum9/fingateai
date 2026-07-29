🔥⚠️⚠️ hey so  first of all ye unlimited process hai nhi but ban sakta hai how ?
this method api key gives you 60 dollar credit okay  for bypassing that  you have to create multiple acciunt with 60 dollar each for 5 acc 60*5=$300 
use it wisely 
YOU WILL GET THE  LATEST KIMI K3 MODEL AS WELL AS THE ALL CLAUDE MODEL also
not always run heavy model use free model via there api and aftere their credit ends 
also you can switch to free models which i have provided in this video okay 
https://www.instagram.com/reel/DadMYnZyPT_/?igsh=Zzk4ZHV3dDR3aHBo
 and for  token saving you can use the  9router setup go to their github 
 
https://github.com/decolua/9router.git


# 🚀 Free Claude Desktop App + Forge AI Setup Guide (macOS & Windows) 🎬

Hey family! Welcome back to **subh.tly**. If you want to use the official **Claude Desktop App (GUI)** on macOS or Windows with your free/cheap **Forge API key** without a paid Claude Pro subscription, you are in the right place!

This guide is custom-made for the **subh.tly** family. Follow these quick steps to get everything running in under 2 
---

## 📥 Step 1: Download & Prepare Claude Desktop

1. Go to the official website: **claude.ai/download** 🌐
2. Download and install **Claude for Mac** or **Claude for Windows**.
3. **⚠️ IMPORTANT:** Once installed, open the app but **DO NOT SIGN IN** with your Google or Email account. Just stay on the login/sign-in screen.

---

## 🔑 Step 2: Get Your Forge API Key

1. Go to the official website: https://www.forge-ai.space/?ref=ref-bf10c469
2. Sign up and get your API key from the developer console (looks like `fg-...`). 🗝️

---

## 🤖 Step 3: Feed This Prompt to Your AI Assistant (1-Click Setup!)

Copy the prompt below and paste it into **any AI Coding Assistant** (like Gemini, Cursor, Cline, or Copilot) running on your computer. It will automatically detect your OS (macOS or Windows), locate your configuration files, and write the settings for you!

```text
Hey! Please configure on my system to use the Forge AI gateway for third-party inference.

Here are the details:
- Base URL: https://forge-gateway-api.fly.dev/v1/
- Key: 	fg-15c8c40163e54438bbb61ad56f433397

Please perform the following actions:


3. Ensure the folder exists. If it doesn't, create it.

4. Look inside that folder for the '_meta.json' file.
   - If '_meta.json' exists, read its contents and parse the "appliedId" field (which is a UUID like "6f4c7f77-8b18-4590-9ec1-5874ed78ca84").
   - If '_meta.json' does NOT exist, create it with a new UUID and set it as the active configuration profile:
     {
       "appliedId": "6f4c7f77-8b18-4590-9ec1-5874ed78ca84",
       "entries": [
         {
           "id": "6f4c7f77-8b18-4590-9ec1-5874ed78ca84",
           "name": "Default"
         }
       ]
     }

5. Locate the active configuration JSON file in that folder (e.g. '<appliedId>.json', which matches the UUID from _meta.json).

6. Write (or overwrite) this JSON file with the following gateway settings:
{
  "inferenceProvider": "gateway",
  "inferenceGatewayBaseUrl": "https://forge-gateway-api.fly.dev/v1/",
  "inferenceGatewayApiKey": "<PASTE_YOUR_FORGE_KEY_HERE>",
  "inferenceGatewayAuthScheme": "x-api-key",
  "inferenceModels": [
    "claude-sonnet-5",
    "claude-sonnet-4-6",
    "claude-opus-4-8",
    "claude-opus-4-6",
    "claude-haiku-4-5-20251001"
    "openai-compatible-forge/moonshotai/kimi-k3"
  ]
}

7. Verify that the files have been written correctly and confirm once the setup is complete.
```

---

## 💻 Step 4: Run Claude Desktop and Chat!

Once the AI assistant completes the setup:

1. **Enable Developer Mode:**
   * **macOS:** Click **Help** → **Troubleshooting** → **Enable Developer Mode**.
   * **Windows:** Click the menu icon (☰) → **Help** → **Troubleshooting** → **Enable Developer Mode**.
2. **Continue with Gateway:** On the sign-in screen, click **"Continue with Gateway"** at the bottom!
3. **Choose Model:** Select **Claude Sonnet 5** in the dropdown and start chatting! 🎉

---
*Created with ❤️ for the subh.tly family. Switch gateways, not vibes.*
