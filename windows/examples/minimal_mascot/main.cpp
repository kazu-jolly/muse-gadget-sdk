/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// A desktop mascot with no networking: a borderless, always-on-top, per-pixel-alpha window that shows a
// muse::gadget::PixelRenderer at 4x. Drag with the left button; right-click for the state menu and Quit.
//   minimal_mascot [--pack file.mspix]   draw the user's pixel-avatar pack (PIXEL_AVATAR.md) instead of the default

#include <windows.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string_view>
#include <vector>

#include "muse_gadget/pixel_renderer.h"
#ifdef MUSE_GADGET_HAS_BUILTIN_PIXEL
#include "muse_gadget/builtin_pixel.h"
#endif

namespace {

using muse::gadget::AvatarState;
using muse::gadget::PixelRenderer;

constexpr int kScale = 4;
constexpr int kSize = PixelRenderer::kWidth * kScale;
constexpr UINT_PTR kTimer = 1;
constexpr UINT kFrameMs = 33; // ~30 fps
constexpr UINT kMenuStateBase = 100;
constexpr UINT kMenuQuit = 1;

const AvatarState kStates[] = {AvatarState::Boot,     AvatarState::Idle,  AvatarState::Listening,
			       AvatarState::Thinking, AvatarState::Speaking, AvatarState::Happy,
			       AvatarState::Error,    AvatarState::Off};

// The renderer used when neither the built-in character nor a pack is available: a bouncing disc in a colour per state.
class PlaceholderRenderer final : public PixelRenderer {
public:
	void Render(AvatarState state, double t, float level, std::uint32_t* argb) override
	{
		static const unsigned colors[] = {0xe0e0ff, 0xa77dff, 0x5cb8ff, 0xe07bff, 0x6ff0bf, 0xffb54d, 0xff5c5c, 0x7c72d0};
		const unsigned rgb = colors[static_cast<int>(state)];
		const double cy = 34 + 3 * std::sin(t * 4) - level * 3;
		const double radius = 18 + level * 4;
		for (int y = 0; y < kHeight; ++y) {
			for (int x = 0; x < kWidth; ++x) {
				const double d = std::hypot(x + 0.5 - 32, y + 0.5 - cy);
				const unsigned a = d < radius ? 255 : 0;
				argb[y * kWidth + x] = a ? 0xff000000u | rgb : 0;
			}
		}
	}
};

struct App {
	std::unique_ptr<PixelRenderer> renderer;
	AvatarState state = AvatarState::Boot;
	HDC mem = nullptr;
	HBITMAP dib = nullptr;
	std::uint32_t* bits = nullptr; // kSize x kSize, top-down, premultiplied BGRA
	LARGE_INTEGER start{}, freq{};
	std::vector<std::uint32_t> frame = std::vector<std::uint32_t>(PixelRenderer::kWidth * PixelRenderer::kHeight);
};

double Now(const App& app)
{
	LARGE_INTEGER now;
	QueryPerformanceCounter(&now);
	return static_cast<double>(now.QuadPart - app.start.QuadPart) / static_cast<double>(app.freq.QuadPart);
}

void Draw(HWND hwnd, App& app)
{
	const double t = Now(app);
	// Boot plays for a moment, then the mascot settles into Idle.
	if (app.state == AvatarState::Boot && t > 2.0)
		app.state = AvatarState::Idle;
	const float level = app.state == AvatarState::Speaking || app.state == AvatarState::Listening
				    ? static_cast<float>(0.5 + 0.4 * std::sin(t * 9))
				    : 0.0f;
	app.renderer->Render(app.state, t, level, app.frame.data());

	// Nearest-neighbour 4x into the DIB.
	for (int y = 0; y < kSize; ++y) {
		const std::uint32_t* src = &app.frame[(y / kScale) * PixelRenderer::kWidth];
		std::uint32_t* dst = app.bits + y * kSize;
		for (int x = 0; x < kSize; ++x)
			dst[x] = src[x / kScale];
	}

	POINT src_pos{0, 0};
	SIZE size{kSize, kSize};
	BLENDFUNCTION blend{AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
	UpdateLayeredWindow(hwnd, nullptr, nullptr, &size, app.mem, &src_pos, 0, &blend, ULW_ALPHA);
}

void ShowMenu(HWND hwnd, const App& app)
{
	HMENU menu = CreatePopupMenu();
	for (UINT i = 0; i < std::size(kStates); ++i) {
		const auto name = muse::gadget::to_string(kStates[i]);
		wchar_t label[32] = {};
		for (std::size_t c = 0; c < name.size() && c < 31; ++c)
			label[c] = static_cast<wchar_t>(name[c]);
		AppendMenuW(menu, MF_STRING | (kStates[i] == app.state ? MF_CHECKED : 0), kMenuStateBase + i, label);
	}
	AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
	AppendMenuW(menu, MF_STRING, kMenuQuit, L"Quit");
	POINT pt;
	GetCursorPos(&pt);
	SetForegroundWindow(hwnd); // so the menu closes when the user clicks elsewhere
	TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
	DestroyMenu(menu);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
	App* app = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
	switch (msg) {
	case WM_TIMER:
		if (app)
			Draw(hwnd, *app);
		return 0;
	case WM_LBUTTONDOWN: // drag the whole window by its client area
		ReleaseCapture();
		SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
		return 0;
	case WM_RBUTTONUP:
		if (app)
			ShowMenu(hwnd, *app);
		return 0;
	case WM_COMMAND:
		if (LOWORD(wp) == kMenuQuit)
			DestroyWindow(hwnd);
		else if (app && LOWORD(wp) >= kMenuStateBase && LOWORD(wp) < kMenuStateBase + std::size(kStates))
			app->state = kStates[LOWORD(wp) - kMenuStateBase];
		return 0;
	case WM_DESTROY:
		PostQuitMessage(0);
		return 0;
	}
	return DefWindowProcW(hwnd, msg, wp, lp);
}

std::unique_ptr<PixelRenderer> LoadPack(const wchar_t* path)
{
	std::FILE* f = nullptr;
	if (_wfopen_s(&f, path, L"rb") != 0 || !f)
		return nullptr;
	std::vector<std::uint8_t> bytes(65536 + 1);
	bytes.resize(std::fread(bytes.data(), 1, bytes.size(), f));
	std::fclose(f);
	return muse::gadget::CreatePackRenderer(bytes.data(), bytes.size());
}

} // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR cmdline, int)
{
	App app;
	int argc = 0;
	wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	(void)cmdline;
	if (argv && argc >= 3 && std::wstring_view(argv[1]) == L"--pack") {
		app.renderer = LoadPack(argv[2]);
		if (!app.renderer) {
			MessageBoxW(nullptr, L"Not a valid pixel-avatar pack.", L"Muse mascot", MB_ICONERROR);
			return 1;
		}
	}
	if (argv)
		LocalFree(argv);
#ifdef MUSE_GADGET_HAS_BUILTIN_PIXEL
	if (!app.renderer)
		app.renderer = muse::gadget::CreateBuiltinRenderer();
#endif
	if (!app.renderer)
		app.renderer = std::make_unique<PlaceholderRenderer>();

	WNDCLASSW wc{};
	wc.lpfnWndProc = WndProc;
	wc.hInstance = inst;
	wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
	wc.lpszClassName = L"MuseMinimalMascot";
	RegisterClassW(&wc);

	HWND hwnd = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST, wc.lpszClassName, L"Muse mascot",
				    WS_POPUP, 200, 200, kSize, kSize, nullptr, nullptr, inst, nullptr);
	if (!hwnd)
		return 1;
	SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&app));

	BITMAPINFO bi{};
	bi.bmiHeader.biSize = sizeof bi.bmiHeader;
	bi.bmiHeader.biWidth = kSize;
	bi.bmiHeader.biHeight = -kSize; // top-down
	bi.bmiHeader.biPlanes = 1;
	bi.bmiHeader.biBitCount = 32;
	bi.bmiHeader.biCompression = BI_RGB;
	app.mem = CreateCompatibleDC(nullptr);
	app.dib = CreateDIBSection(app.mem, &bi, DIB_RGB_COLORS, reinterpret_cast<void**>(&app.bits), nullptr, 0);
	if (!app.dib)
		return 1;
	SelectObject(app.mem, app.dib);

	QueryPerformanceFrequency(&app.freq);
	QueryPerformanceCounter(&app.start);
	Draw(hwnd, app);
	ShowWindow(hwnd, SW_SHOWNOACTIVATE);
	SetTimer(hwnd, kTimer, kFrameMs, nullptr);

	MSG msg;
	while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
		TranslateMessage(&msg);
		DispatchMessageW(&msg);
	}
	DeleteObject(app.dib);
	DeleteDC(app.mem);
	return static_cast<int>(msg.wParam);
}
