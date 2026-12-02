"""Camera platform for BTicino HOMETOUCH integration."""

from __future__ import annotations

import asyncio
import logging
import os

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
FFMPEG_INPUT_ARGS = [
    "-y",
    "-loglevel", "error",
    "-fflags", "nobuffer",
    "-flags", "low_delay",
    "-analyzeduration", "1500000",
    "-probesize", "500000",
    "-protocol_whitelist", "file,udp,rtp,crypto,srtp",
]


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the BTicino HOMETOUCH camera platform."""
    client: HometouchClient = hass.data[DOMAIN][entry.entry_id]["client"]

    entities = [
        HometouchCamera(
            client=client,
            entry=entry,
            devaddr="20",
            name="Telecamera Cancello",
            unique_id_suffix="camera",
            icon="mdi:cctv",
        ),
        HometouchCamera(
            client=client,
            entry=entry,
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
        devaddr: str,
        name: str,
        unique_id_suffix: str,
        icon: str,
    ) -> None:
        """Initialize the camera."""
        super().__init__()
        self._client = client
        self._entry = entry
        self._devaddr = devaddr
        self._attr_name = name
        self._attr_icon = icon
        self._attr_unique_id = f"{entry.entry_id}_{unique_id_suffix}"
        self._last_image: bytes | None = None
        self._streaming_mjpeg = False

        custom_url = self._entry.options.get(
            CONF_STREAM_URL, self._entry.data.get(CONF_STREAM_URL, "")
        )
        # Only enable HLS/WebRTC STREAM feature if the user configured a custom RTSP/HTTP URL.
        # For native SIP SRTP video we use low-latency direct MJPEG streaming via FFmpeg.
        if custom_url:
            self._attr_supported_features = CameraEntityFeature.STREAM
        else:
            self._attr_supported_features = CameraEntityFeature(0)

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
        """Return the source stream URL (only used when custom stream URL is set)."""
        custom_url = self._get_custom_url()
        if custom_url:
            return custom_url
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
        # If live MJPEG stream is already running (bound to UDP 9078), return latest frame
        if self._streaming_mjpeg:
            return self._last_image

        # If idle and we already have a cached thumbnail, avoid waking up the intercom on dashboard polls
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

        sdp_path = await self._ensure_sip_video(duration=45)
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
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None
            buf = bytearray()
            while True:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(16384), timeout=10.0)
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
