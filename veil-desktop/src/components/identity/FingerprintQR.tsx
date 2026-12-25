import { createMemo, createSignal, onCleanup, Show } from "solid-js";
import { encode } from "uqr";

const prefix = "veil-identity:account-v2:";
export function matchesIdentityQR(payload: string, fingerprint: string) {
  return /^[0-9a-f]{64}$/.test(fingerprint) && payload === prefix + fingerprint;
}

function makeQR(fingerprint: string) {
  if (!/^[0-9a-f]{64}$/.test(fingerprint)) return;
  const { data, size } = encode(prefix + fingerprint, { ecc: "M", border: 0 });
  let path = "";
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      if (data[y][x]) path += "M" + (x + 4) + " " + (y + 4) + "h1v1h-1z";
    }
  return { size: size + 8, path };
}

async function readPNG(file: File) {
  if (file.size > 4 * 1024 * 1024 || file.type !== "image/png") throw Error();
  const h = new DataView(await file.slice(0, 24).arrayBuffer());
  const w = h.getUint32(16),
    height = h.getUint32(20);
  if (
    h.getUint32(0) !== 0x89504e47 ||
    h.getUint32(4) !== 0x0d0a1a0a ||
    h.getUint32(12) !== 0x49484452 ||
    !w ||
    !height ||
    w > 2048 ||
    height > 2048
  )
    throw Error();
  const bitmap = await createImageBitmap(file);
  try {
    if (bitmap.width !== w || bitmap.height !== height) throw Error();
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = height;
    const context = canvas.getContext("2d");
    if (!context) throw Error();
    context.drawImage(bitmap, 0, 0);
    const { default: jsQR } = await import("jsqr");
    const scan = jsQR(context.getImageData(0, 0, w, height).data, w, height);
    if (!scan) throw Error();
    return scan.data;
  } finally {
    bitmap.close();
  }
}

export function FingerprintQR(props: { fingerprint: string; onBlocked?: (blocked: boolean) => void }) {
  const [open, setOpen] = createSignal(false);
  const [status, setStatus] = createSignal("");
  const qr = createMemo(() => (open() ? makeQR(props.fingerprint) : undefined));
  let input!: HTMLInputElement;
  let generation = 0;
  onCleanup(() => {
    generation++;
    props.onBlocked?.(false);
  });
  const check = async (file: File) => {
    const active = ++generation,
      expected = props.fingerprint;
    setStatus("Reading image locally…");
    try {
      const value = await readPNG(file);
      if (generation === active && expected === props.fingerprint) {
        const match = matchesIdentityQR(value, expected);
        props.onBlocked?.(!match);
        setStatus(
          match
            ? "Fingerprints match. Confirm below only if the image came from your contact over a trusted channel."
            : "Fingerprints differ. Do not confirm this contact.",
        );
      }
    } catch {
      if (generation === active) setStatus("Use a clear PNG up to 2048 × 2048 pixels and 4 MiB.");
    }
  };
  return (
    <div class="veil-qr">
      <button
        type="button"
        aria-expanded={open()}
        onClick={() => {
          generation++;
          setStatus("");
          props.onBlocked?.(false);
          setOpen(!open());
        }}
      >
        Compare by QR
      </button>
      <Show when={qr()}>
        {(q) => (
          <>
            <div>
              <svg
                role="img"
                aria-label="Account fingerprint QR"
                shape-rendering="crispEdges"
                viewBox={"0 0 " + q().size + " " + q().size}
              >
                <rect width="100%" height="100%" fill="white" />
                <path fill="black" d={q().path} />
              </svg>
            </div>
            <p>
              Compare in person or open your contact's PNG from a separate trusted channel. The image
              stays here.
            </p>
            <input
              hidden
              ref={input}
              type="file"
              accept="image/png"
              onChange={(e) => {
                const f = e.currentTarget.files?.[0];
                e.currentTarget.value = "";
                if (f) void check(f);
              }}
            />
            <button type="button" onClick={() => input.click()}>
              Read QR from PNG
            </button>
            <p role="status">{status()}</p>
          </>
        )}
      </Show>
    </div>
  );
}
