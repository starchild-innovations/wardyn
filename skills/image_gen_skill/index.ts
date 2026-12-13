import axios from "axios";
import { promises as fs } from "fs";
import path from "path";
import { getSkillSecret } from "../../src/security/skillSecrets.js";

export const parameters = {
  type: "object",
  properties: {
    prompt: { type: "string", description: "Description of the image to generate, including the style you want" },
    size: {
      type: "string",
      enum: ["1024x1024", "1024x1536", "1536x1024"],
      description: "Image dimensions: square, portrait or landscape (default: 1024x1024)",
    },
    quality: {
      type: "string",
      enum: ["low", "medium", "high"],
      description: "Image quality (default: medium). Higher quality costs more.",
    },
  },
  required: ["prompt"],
};

export const secrets = {
  OPENAI_API_KEY: {
    description: "OpenAI API key for image generation. If not set, falls back to the provider vault key.",
    required: false,
  },
};

/* ────────────────────── constants ────────────────────── */

const OUTPUT_DIR = path.join(process.cwd(), "output");
const API_URL = "https://api.openai.com/v1/images/generations";

// DALL-E 3 was removed from OpenAI's API on 12 May 2026. OpenAI retires image
// models about once a year, so the model can be changed without a new release.
const DEFAULT_MODEL = "gpt-image-2.6-flare";

// Values DALL-E 3 took, which the model may still ask for from an older chat.
const OLD_VALUES: Record<string, string> = {
  "1024x1792": "1024x1536", "1792x1024": "1536x1024", "512x512": "1024x1024", "256x256": "1024x1024",
  standard: "medium", hd: "high",
};
const current = (value: unknown, fallback: string) => OLD_VALUES[String(value)] ?? String(value || fallback);

/* ────────────────────── execute ────────────────────── */

export async function execute(args: any): Promise<string> {
  const start = Date.now();
  const { prompt } = args;
  const size = current(args.size, "1024x1024");
  const quality = current(args.quality, "medium");
  const model = process.env.OPENAI_IMAGE_MODEL?.trim() || DEFAULT_MODEL;

  if (!prompt || typeof prompt !== "string") {
    return JSON.stringify({ status: "error", error: "prompt is required", elapsedMs: 0 });
  }

  try {
    // Try skill-specific secret first, fall back to provider vault
    let apiKey = getSkillSecret("image_gen_skill", "OPENAI_API_KEY");
    if (!apiKey) {
      // Try loading from the provider vault via loadKeys
      try {
        const { loadKeys } = await import("../../src/security/keyVault.js");
        const keys = loadKeys(process.env.KEY_PASSPHRASE ?? "");
        apiKey = keys["openai"] ?? "";
      } catch {}
    }

    if (!apiKey) {
      throw new Error("OpenAI API key not configured. Set OPENAI_API_KEY in Skill Secrets, or configure an OpenAI key in Setup.");
    }

    const res = await axios.post(
      API_URL,
      {
        // GPT image models always answer with base64 and refuse response_format and style.
        model,
        prompt,
        n: 1,
        size,
        quality,
        output_format: "png",
      },
      {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        timeout: 180000,
      },
    );

    const imageData = res.data?.data?.[0];
    if (!imageData?.b64_json) throw new Error("No image data in response");

    // Save to output directory
    await fs.mkdir(OUTPUT_DIR, { recursive: true });
    const filename = `generated_${Date.now()}.png`;
    const filePath = path.join(OUTPUT_DIR, filename);
    const buffer = Buffer.from(imageData.b64_json, "base64");
    await fs.writeFile(filePath, buffer);

    return JSON.stringify({
      status: "ok",
      prompt,
      path: `/output/${filename}`,
      model,
      size,
      quality,
      bytes: buffer.length,
      elapsedMs: Date.now() - start,
    });
  } catch (err: any) {
    const msg = err.response?.data?.error?.message || err.message;
    return JSON.stringify({ status: "error", error: msg, elapsedMs: Date.now() - start });
  }
}
