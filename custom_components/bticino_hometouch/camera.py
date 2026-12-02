"""Camera platform for BTicino HOMETOUCH integration."""

from __future__ import annotations

import asyncio
import logging
import os
import time

from aiohttp import web
from homeassistant.components.camera import Camera, CameraEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .client import HometouchClient
from .const import CONF_STREAM_URL, DOMAIN

_LOGGER = logging.getLogger(__name__)

JPEG_START = b"\xff\xd8"
JPEG_END = b"\xff\xd9"
MAX_STREAM_DURATION = 30  # Hard safety limit (seconds) to keep condo bus free
FFMPEG_INPUT_ARGS = [
    "-y",
    "-loglevel", "error",
    "-fflags", "nobuffer",
    "-flags", "low_delay",
    "-analyzeduration", "1500000",
    "-probesize", "500000",
    "-protocol_whitelist", "file,udp,rtp,crypto,srtp",
]


class _LocalH264StreamRelay:
    """Loopback-only HTTP MPEG-TS relay exposing the SIP SRTP H.264 feed to HomeKit/HA."""

    def __init__(self, hass: HomeAssistant, client: HometouchClient) -> None:
        self._hass = hass
        self._client = client
        self._runner: web.AppRunner | None = None
        self.port: int | None = None
        self.is_streaming = False

    async def async_start(self) -> None:
        """Start the loopback HTTP server on an ephemeral port."""
        app = web.Application()
        app.router.add_get("/stream/{devaddr}", self._handle_stream)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        if site._server and site._server.sockets:
            self.port = site._server.sockets[0].getsockname()[1]
            _LOGGER.debug("Avviato relay video locale su http://127.0.0.1:%s", self.port)

    async def async_stop(self) -> None:
        """Stop the loopback HTTP server cleanly."""
        self._client.stop_camera()
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
            self.port = None

    async def _ensure_sdp(self, devaddr: str, duration: int) -> str | None:
        """Wake up intercom via SIP and wait for the SDP file."""
        if not self._client.is_video_active or self._client.active_devaddr != devaddr:
            if self._client.is_video_active:
                self._client.stop_camera()
                await asyncio.sleep(0.5)

            self._client.video_ready_event.clear()
            self._hass.async_create_task(
                self._client.async_trigger_camera(duration=duration, devaddr=devaddr)
            )
            try:
                await asyncio.wait_for(self._client.video_ready_event.wait(), timeout=8.0)
            except asyncio.TimeoutError:
                _LOGGER.warning("Timeout attesa attivazione video SIP (DEVADDR %s)", devaddr)
                return None

        sdp_path = f"/tmp/bticino_camera_{devaddr}.sdp"
        if os.path.exists(sdp_path):
            return sdp_path
        if os.path.exists("/tmp/bticino_camera.sdp"):
            return "/tmp/bticino_camera.sdp"
        return None

    async def _handle_stream(self, request: web.Request) -> web.StreamResponse:
        """Serve H.264 MPEG-TS remuxed directly from SIP SRTP (used by HomeKit Bridge / HA stream)."""
        devaddr = request.match_info.get("devaddr", "20")
        sdp_path = await self._ensure_sdp(devaddr, duration=MAX_STREAM_DURATION)
        if not sdp_path:
            return web.Response(status=503, text="SIP video unavailable")

        response = web.StreamResponse(
            status=200,
            reason="OK",
            headers={
                "Content-Type": "video/mp2t",
                "Cache-Control": "no-cache",
            },
        )
        await response.prepare(request)

        cmd = [
            "ffmpeg",
            *FFMPEG_INPUT_ARGS,
            "-i", sdp_path,
            "-c:v", "copy",
            "-f", "mpegts",
            "pipe:1",
        ]

        proc = None
        self.is_streaming = True
        started = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None
            while time.monotonic() - started < MAX_STREAM_DURATION:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(16384), timeout=8.0)
                except asyncio.TimeoutError:
                    _LOGGER.debug("Timeout lettura stream MPEG-TS locale (DEVADDR %s)", devaddr)
                    break
                if not chunk:
                    break
                await response.write(chunk)
        except (ConnectionResetError, asyncio.CancelledError):
            _LOGGER.debug("Client disconnesso dal relay video locale (DEVADDR %s)", devaddr)
        except Exception as exc:
            _LOGGER.debug("Errore relay video locale (DEVADDR %s): %s", devaddr, exc)
        finally:
            self.is_streaming = False
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            # Immediately send SIP BYE so the condo intercom bus is released right away
            self._client.stop_camera()

        return response


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the BTicino HOMETOUCH camera platform."""
    client: HometouchClient = hass.data[DOMAIN][entry.entry_id]["client"]

    relay = _LocalH264StreamRelay(hass, client)
    await relay.async_start()
    entry.async_on_unload(relay.async_stop)

    entities = [
        HometouchCamera(
            client=client,
            entry=entry,
            relay=relay,
            devaddr="20",
            name="Telecamera Cancello",
            unique_id_suffix="camera",
            icon="mdi:cctv",
        ),
        HometouchCamera(
            client=client,
            entry=entry,
            relay=relay,
            devaddr="21",
            name="Telecamera Portoncino",
            unique_id_suffix="camera_secondary",
            icon="mdi:camera-wireless",
        ),
    ]

    async_add_entities(entities)


class HometouchCamera(Camera):
    """Camera entity for BTicino HOMETOUCH intercom video stream."""

    _attr_has_entity_name = True

    def __init__(
        self,
        client: HometouchClient,
        entry: ConfigEntry,
        relay: _LocalH264StreamRelay,
        devaddr: str,
        name: str,
        unique_id_suffix: str,
        icon: str,
    ) -> None:
        """Initialize the camera."""
        super().__init__()
        self._client = client
        self._entry = entry
        self._relay = relay
        self._devaddr = devaddr
        self._attr_name = name
        self._attr_icon = icon
        self._attr_unique_id = f"{entry.entry_id}_{unique_id_suffix}"
        # Keep STREAM feature disabled unless a custom RTSP URL is configured:
        # HA's built-in stream/go2rtc component retries aggressively in a loop on temporary
        # streams, causing repeated physical relay clicks on the intercom.
        # HA UI will cleanly use handle_async_mjpeg_stream (1 click ON / 1 click OFF),
        # while HomeKit Bridge still reads stream_source() directly on demand.
        if self._get_custom_url():
            self._attr_supported_features = CameraEntityFeature.STREAM
        else:
            self._attr_supported_features = CameraEntityFeature(0)
        self._last_image: bytes | None = None
        self._streaming_mjpeg = False

        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=f"BTicino HOMETOUCH ({client.host})",
            manufacturer="BTicino / Legrand",
            model="HOMETOUCH (3488)",
            configuration_url=f"http://{client.host}",
        )

    def _get_custom_url(self) -> str:
        """Return user-configured custom stream URL if any."""
        return self._entry.options.get(
            CONF_STREAM_URL, self._entry.data.get(CONF_STREAM_URL, "")
        )

    def _get_sdp_path(self) -> str | None:
        """Return the active SDP file path for this camera."""
        sdp_path = f"/tmp/bticino_camera_{self._devaddr}.sdp"
        if os.path.exists(sdp_path):
            return sdp_path
        if os.path.exists("/tmp/bticino_camera.sdp"):
            return "/tmp/bticino_camera.sdp"
        return None

    async def stream_source(self) -> str | None:
        """Return the source stream URL (custom URL or local H.264 MPEG-TS relay for HomeKit/HA)."""
        custom_url = self._get_custom_url()
        if custom_url:
            return custom_url
        if self._relay.port:
            return f"http://127.0.0.1:{self._relay.port}/stream/{self._devaddr}"
        return None

    async def _ensure_sip_video(self, duration: int = 10) -> str | None:
        """Wake up intercom camera via SIP and wait for the SDP file to be ready."""
        if not self._client.is_video_active or self._client.active_devaddr != self._devaddr:
            if self._client.is_video_active:
                self._client.stop_camera()
                await asyncio.sleep(0.5)

            self._client.video_ready_event.clear()
            self.hass.async_create_task(
                self._client.async_trigger_camera(duration=duration, devaddr=self._devaddr)
            )
            try:
                await asyncio.wait_for(self._client.video_ready_event.wait(), timeout=8.0)
            except asyncio.TimeoutError:
                _LOGGER.warning(
                    "Timeout attesa attivazione video SIP per %s (DEVADDR %s)",
                    self.name,
                    self._devaddr,
                )
                return None

        return self._get_sdp_path()

    async def async_camera_image(
        self, width: int | None = None, height: int | None = None
    ) -> bytes | None:
        """Return a still JPEG image from the camera."""
        # If a live stream (MJPEG or HomeKit relay) is already bound to UDP 9078, return cached frame
        if self._streaming_mjpeg or self._relay.is_streaming:
            return self._last_image

        # If idle and we already have a cached thumbnail, avoid waking up the intercom on dashboard/HomeKit polls
        if not self._client.is_video_active and self._last_image is not None:
            return self._last_image

        started_here = not self._client.is_video_active
        sdp_path = await self._ensure_sip_video(duration=10)
        if not sdp_path:
            return self._last_image

        cmd = [
            "ffmpeg",
            *FFMPEG_INPUT_ARGS,
            "-i", sdp_path,
            "-frames:v", "1",
            "-f", "image2pipe",
            "-vcodec", "mjpeg",
            "-q:v", "3",
            "pipe:1",
        ]
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=8.0)
            if stdout and stdout.startswith(JPEG_START):
                self._last_image = stdout
                return stdout
            if stderr:
                _LOGGER.debug(
                    "FFmpeg snapshot stderr per %s: %s",
                    self.name,
                    stderr.decode(errors="replace")[-500:],
                )
        except asyncio.TimeoutError:
            _LOGGER.warning("Timeout FFmpeg durante cattura snapshot per %s", self.name)
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
        except Exception as exc:
            _LOGGER.debug("Errore acquisizione frame FFmpeg per %s: %s", self.name, exc)
        finally:
            if started_here:
                self._client.stop_camera()

        return self._last_image

    async def handle_async_mjpeg_stream(
        self, request: web.Request
    ) -> web.StreamResponse | None:
        """Stream live MJPEG directly from the SIP SRTP H.264 feed via FFmpeg."""
        if self._get_custom_url():
            return await super().handle_async_mjpeg_stream(request)

        sdp_path = await self._ensure_sip_video(duration=MAX_STREAM_DURATION)
        if not sdp_path:
            return await super().handle_async_mjpeg_stream(request)

        response = web.StreamResponse(
            status=200,
            reason="OK",
            headers={
                "Content-Type": "multipart/x-mixed-replace; boundary=frame",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
            },
        )
        await response.prepare(request)

        cmd = [
            "ffmpeg",
            *FFMPEG_INPUT_ARGS,
            "-i", sdp_path,
            "-f", "mjpeg",
            "-q:v", "5",
            "pipe:1",
        ]

        proc = None
        self._streaming_mjpeg = True
        started = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None
            buf = bytearray()
            while time.monotonic() - started < MAX_STREAM_DURATION:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(16384), timeout=8.0)
                except asyncio.TimeoutError:
                    _LOGGER.debug("Timeout lettura frame MJPEG per %s", self.name)
                    break
                if not chunk:
                    break
                buf.extend(chunk)

                while True:
                    start = buf.find(JPEG_START)
                    if start == -1:
                        buf.clear()
                        break
                    end = buf.find(JPEG_END, start + 2)
                    if end == -1:
                        if start > 0:
                            del buf[:start]
                        break

                    frame = bytes(buf[start : end + 2])
                    del buf[: end + 2]
                    self._last_image = frame

                    part = (
                        b"--frame\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(frame)}\r\n\r\n".encode("ascii")
                        + frame
                        + b"\r\n"
                    )
                    await response.write(part)
        except (ConnectionResetError, asyncio.CancelledError):
            _LOGGER.debug("Client disconnesso dallo stream MJPEG di %s", self.name)
        except Exception as exc:
            _LOGGER.debug("Errore stream MJPEG per %s: %s", self.name, exc)
        finally:
            self._streaming_mjpeg = False
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            # Immediately end the SIP video call when the user closes the live view
            self._client.stop_camera()

        return response
