# image_gen_skill
Purpose: Generate images with OpenAI's image model. Saves generated images to /output/ for viewing.
Call name: "image_gen_skill"
Args: { prompt: "a cat wearing a space helmet", size?: "1024x1024", quality?: "low"|"medium"|"high" }. Put the style you want in the prompt.
Sizes: 1024x1024 (square), 1024x1536 (portrait), 1536x1024 (landscape)
Secrets (optional): OPENAI_API_KEY in Skill Secrets. Falls back to the OpenAI key from provider vault if not set.
Returns: JSON with { status, prompt, path, model, size, quality, bytes, elapsedMs }
The image is accessible at the returned path (e.g. /output/generated_123.png).
