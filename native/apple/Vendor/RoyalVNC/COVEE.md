# RoyalVNCKit in Covee

Source: <https://github.com/royalapplications/royalvnc>, commit `92d4427c73817d8f849bb289ff190aa4b40c44ea` (release 1.1.0). The upstream repository was archived in September 2026, so Covee keeps this copy. License: MIT, in `LICENSE`.

Covee uses it for screen sharing in the iPhone and iPad app. On a Mac, Covee opens macOS Screen Sharing instead.

## What differs from upstream

- `Package.swift` builds a static library for Apple platforms only. Upstream's library is dynamic, and Xcode then inferred that the iPhone app depends on the Mac app, which shares the name Covee.
- `Sources` holds only `RoyalVNCKit`, `RoyalVNCKitC`, `d3des` and `Z`, which links the system's zlib. The bundled zlib for Windows and the demos are left out.
- The JPEG and PNG packages are not used. Upstream needs them only on Linux, Windows and Android; on Apple platforms the Tight encoding decodes with ImageIO.
- CryptoSwift is pinned to the commit that upstream's release resolved, `a59b4d91ebb22011656c830f874fe7152e183a57` on royalapplications/CryptoSwift.
- Outgoing input uses a per-connection Swift AsyncStream. This replaces an unsynchronized array and a send loop that polled every 10 ms. The stream ends on disconnect.
- The viewer can renegotiate picture preferences, request a full refresh and report the most recent pixel encoding. CopyRect leaves that report unchanged.
- The [RFB Open H.264 encoding](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst#open-h264-encoding) uses VideoToolbox for Baseline pictures. Contexts belong to one connection. The decoder accepts up to 64 rectangle contexts, 16 MiB per update and 4096 × 2304 pixels per picture. Three consecutive decoding errors trigger a request for conventional encodings and a full refresh.
- Network.framework disables Nagle's algorithm for interactive input. The serial RFB reader keeps up to 64 KiB of incoming data to parse multiple small fields per receive. Only consecutive unsent hover positions may be replaced. Drag, wheel, key and button events keep their order.
- The [SetDesktopSize extension](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst#setdesktopsize) is available only after a single-screen ExtendedDesktopSize advertisement. A rejected resize leaves the existing framebuffer intact.
- The Apple transport accepts optional TLS options before connecting. Covee supplies these only for an explicitly paired Mac stream and reads the server desktop name to present view-only sessions. Ordinary VNC connections keep their existing negotiation.
