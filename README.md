# E-Connect Extensions Marketplace

Kho lưu trữ phân phối chính thức và tài liệu hướng dẫn phát triển các tiện ích mở rộng (**Extensions**) cho hệ sinh thái nhà thông minh **E-Connect Smart Home**.

E-Connect áp dụng mô hình **Folder-Based Architecture** (thư mục không nén) kết hợp với cơ chế **Auto-Discovery** trực tiếp qua tệp định danh `manifest.json`.

---

## 🏗️ Cấu Trúc Phân Cấp Thư Mục Tiện Ích (Extension File Hierarchy)

Một tiện ích mở rộng trong E-Connect là **một thư mục độc lập** (Folder-Based Architecture), được đặt tên theo slug định danh (`extension_id`). Toàn bộ cấu trúc phân cấp tệp tin bên trong thư mục tiện ích phải tuân thủ chuẩn sau:

```text
<extension_folder>/                      <-- Thư mục gốc của Extension (đặt tên theo slug extension_id)
│
├── manifest.json                        <-- [BẮT BUỘC] Tệp định danh metadata, cấu hình hooks & device schemas
│                                            (Phải nằm trực tiếp tại cấp gốc của thư mục tiện ích)
│
├── main.py                              <-- [BẮT BUỘC] File entrypoint thực thi chính (hoặc tệp khai báo tại package.entrypoint)
│                                            Chứa định nghĩa các hàm hooks: validate_command, execute_command, probe_state
│
├── driver.py / protocol.py              <-- [KHUYẾN NGHỊ] Module điều khiển giao tiếp phần cứng (LAN socket, HTTP, Serial, MQTT)
├── utils.py / helpers.py                <-- [TÙY CHỌN] Các hàm tiện ích bổ trợ xử lý dữ liệu, chuyển đổi trạng thái
│
├── lib/                                 <-- [TÙY CHỌN] Gói thư viện hoặc các module nghiệp vụ nội bộ phân tách
│   ├── __init__.py
│   └── client.py
│
└── assets/                              <-- [TÙY CHỌN] Thư mục chứa tài nguyên tĩnh (icons, ảnh minh họa tĩnh nếu có)
    └── icon.png
```

### 1. Chi tiết các thành phần trong cấu trúc Extension

* **`manifest.json` (Bắt buộc tại root của extension)**:
  - Đây là tệp định danh quan trọng nhất, đóng vai trò bản đồ thông tin của tiện ích.
  - Phải nằm trực tiếp tại thư mục gốc của tiện ích (ví dụ: `<extension_folder>/manifest.json`). Không được đặt bên trong bất kỳ thư mục con nào.
  - Máy chủ E-Connect và Marketplace đọc trực tiếp tệp này để xác định `extension_id`, phiên bản, tác giả, icon, danh mục và toàn bộ danh sách `device_schemas`.

* **File Entrypoint (`main.py` - Bắt buộc)**:
  - Là tệp mã nguồn Python chính được chỉ định tại trường `package.entrypoint` trong `manifest.json`.
  - File này là nơi E-Connect Server nạp vào runtime và trực tiếp gọi các hàm hook (`validate_command`, `execute_command`, `probe_state`, `discover_devices`).

* **Mã nguồn logic & giao tiếp thiết bị (`driver.py`, `protocol.py`, `utils.py`)**:
  - Nhà phát triển có thể tự do tổ chức các tệp module Python nội bộ phục vụ cho việc kết nối socket LAN, giao tiếp HTTP REST API, điều khiển serial port hoặc MQTT client.
  - Tất cả các file Python phải được mã hóa theo chuẩn **UTF-8** và không chứa mã độc hại.

* **Thư viện / Module con (`lib/`) & Tài nguyên (`assets/`)**:
  - Dành cho các dự án phức tạp cần chia tách logic thành nhiều package con hoặc lưu trữ tài nguyên tĩnh nhẹ.

### 2. Quy chuẩn vệ sinh thư mục & tệp tin (File Hygiene Rules)

Để đảm bảo an toàn, hiệu năng và tính toàn vẹn khi phân phối trên Marketplace:

> [!IMPORTANT]
> - **Chỉ sử dụng thư mục mở (Uncompressed Folders)**: Tuyệt đối không commit tệp nén (`*.zip`, `*.tar`, `*.tar.gz`, `*.rar`, `*.7z`). E-Connect quét và phân phối trực tiếp từ cấu trúc thư mục.
> - **Tuyệt đối cấm tệp rác hệ điều hành**:
>   - macOS: `.DS_Store`, `__MACOSX/`, tệp ẩn `._*`
>   - Windows: `Thumbs.db`, `desktop.ini`
> - **Tuyệt đối cấm cache mã nguồn & bytecode biên dịch**:
>   - Python bytecode: `__pycache__/`, `*.pyc`, `*.pyo`, `*.pyd`
> - **Tuyệt đối cấm metadata phiên bản hoặc IDE**:
>   - `.git/`, `.vscode/`, `.idea/`, `.pytest_cache/`
> - **Giới hạn dung lượng an toàn**:
>   - Toàn bộ thư mục tiện ích tối đa **25 MB**.

---

## ⚙️ Kiến Trúc Tiện Ích & Các Hooks Bắt Buộc (Extension Architecture)

Môi trường thực thi của Extension là **Python 3.11+**. Khi máy chủ E-Connect vận hành, hệ thống sẽ nạp module được chỉ định tại `package.entrypoint` (mặc định là `main.py`) và điều phối tương tác thông qua các hàm **Hook**.

### 1. Chi tiết 3 Hooks bắt buộc

```python
# main.py
from __future__ import annotations
from typing import Any

def validate_command(device: dict[str, Any], command: dict[str, Any]) -> None:
    """
    [BẮT BUỘC] Xác thực cú pháp và giá trị của lệnh trước khi thực thi.
    
    :param device: Thông tin thiết bị gồm config người dùng nhập, schema_snapshot.
    :param command: Lệnh gồm tên command và tham số args.
    :raises ValueError: Ném ngoại lệ nếu tham số hoặc giá trị không hợp lệ.
    """
    cmd = command.get("command")
    args = command.get("args", {})
    if cmd == "set_brightness":
        brightness = args.get("brightness")
        if brightness is None or not (0 <= brightness <= 100):
            raise ValueError("Độ sáng 'brightness' phải nằm trong khoảng 0 đến 100.")


def execute_command(device: dict[str, Any], command: dict[str, Any]) -> dict[str, Any]:
    """
    [BẮT BUỘC] Gửi tín hiệu điều khiển tới thiết bị qua LAN socket, HTTP REST, Zigbee/MQTT hoặc Serial.
    
    :param device: Context thiết bị và cấu hình kết nối (ví dụ: device["config"]["ip_address"]).
    :param command: Lệnh và tham số thực thi.
    :return: Dictionary chứa trạng thái và thông báo kết quả.
    """
    cmd = command.get("command")
    # Thực hiện giao tiếp với thiết bị phần cứng...
    return {
        "status": "success",
        "message": f"Đã thực thi thành công lệnh {cmd}."
    }


def probe_state(device: dict[str, Any]) -> dict[str, Any]:
    """
    [BẮT BUỘC] Thăm dò trạng thái phần cứng thời gian thực (online/offline, trạng thái bật/tắt, giá trị cảm biến).
    
    :param device: Context thiết bị, cấu hình kết nối và trạng thái gần nhất (last_state).
    :return: Dictionary chuẩn định dạng: {"connected": bool, "state": {...}}
    """
    # Gửi gói tin ping / query trạng thái thiết bị...
    return {
        "connected": True,
        "state": {
            "power": "on",
            "brightness": 85,
            "color_temperature": 4000
        }
    }
```

### 2. Hook tùy chọn: Tự động tìm kiếm thiết bị (`discover_devices`)

```python
def discover_devices(timeout: float = 3.0) -> list[dict[str, Any]]:
    """
    [TÙY CHỌN] Tự động quét và phát hiện các thiết bị tương thích trên mạng LAN (SSDP, mDNS, UDP Broadcast).
    
    :return: Danh sách thiết bị tìm thấy kèm cấu hình ban đầu để người dùng ghép nối nhanh.
    """
    return [
        {
            "schema_id": "yeelight_white_light",
            "name": "Yeelight Lamp (192.168.1.105)",
            "config": {"ip_address": "192.168.1.105"}
        }
    ]
```

### 3. Cấu trúc tham số Context

* **`device`**:
  * `device["config"]`: Dữ liệu người dùng cấu hình theo `config_schema` (ví dụ: `ip_address`, `port`, `ieee_address`, `token`).
  * `device["schema_snapshot"]`: Bản sao schema của thiết bị (`display.card_type`, `display.capabilities`, v.v.).
  * `device["last_state"]`: Trạng thái thiết bị được ghi nhận gần nhất.
* **`command`**:
  * `command["command"]`: Tên hành động (`"turn_on"`, `"turn_off"`, `"set_brightness"`, `"set_rgb"`, `"set_color_temperature"`, ...).
  * `command["args"]`: Đối số truyền vào (ví dụ: `{"brightness": 75}`).

---

## 📄 Hướng Dẫn Viết `manifest.json` Chuẩn (Specification v1.0)

Tệp `manifest.json` là trái tim của mỗi tiện ích, cung cấp định danh, thông tin nhà sản xuất, cấu hình hook thực thi và các schema thiết bị hiển thị lên giao diện Web UI / Mobile App.

### 1. Tệp `manifest.json` mẫu hoàn chỉnh

```json
{
  "manifest_version": "1.0",
  "extension_id": "smart_lighting_pro",
  "name": "Smart Lighting Pro",
  "version": "1.0.0",
  "author": "Experience",
  "contributor": "ryzen30xx",
  "icon": "lightbulb",
  "categories": [
    "light",
    "3rd party"
  ],
  "description": "Tiện ích điều khiển hệ thống chiếu sáng thông minh thế hệ mới qua mạng nội bộ LAN.",
  "provider": {
    "key": "smart_lighting",
    "display_name": "Smart Lighting"
  },
  "package": {
    "runtime": "python",
    "entrypoint": "main.py",
    "hooks": {
      "validate_command": "validate_command",
      "execute_command": "execute_command",
      "probe_state": "probe_state",
      "discover_devices": "discover_devices"
    }
  },
  "device_schemas": [
    {
      "schema_id": "rgb_ambient_light",
      "device_type": "light",
      "name": "Đèn RGB Ambient",
      "default_name": "Đèn RGB Thông Minh",
      "description": "Điều khiển bật/tắt, độ sáng, dải màu RGB và nhiệt độ màu.",
      "display": {
        "card_type": "light",
        "capabilities": [
          "power",
          "brightness",
          "rgb",
          "color_temperature"
        ],
        "temperature_range": {
          "min": 1700,
          "max": 6500
        }
      },
      "config_schema": {
        "fields": [
          {
            "key": "ip_address",
            "label": "Địa chỉ IP",
            "type": "string",
            "required": true
          },
          {
            "key": "port",
            "label": "Cổng kết nối (Port)",
            "type": "number",
            "required": false,
            "default": 55443
          }
        ]
      }
    }
  ]
}
```

### 2. Bảng giải thích chi tiết các trường trong `manifest.json`

| Tên Trường | Kiểu Dữ Liệu | Bắt Buộc | Ràng Buộc & Quy Chuẩn | Mô Tả & Ví Dụ |
|---|---|---|---|---|
| `manifest_version` | String | Có | Phải là `"1.0"` | Phiên bản đặc tả kỹ thuật manifest |
| `extension_id` | String | Có | Slug chữ thường `^[a-z0-9][a-z0-9_-]{1,119}$` | Định danh duy nhất trên Marketplace, ví dụ: `yeelight_control` |
| `name` | String | Có | 1 - 100 ký tự | Tên hiển thị người dùng nhìn thấy trên chợ ứng dụng |
| `version` | String | Có | Chuỗi Semantic Versioning (`x.y.z`) | Phiên bản tiện ích, ví dụ: `1.0.0` |
| `author` | String | Có | 2 - 100 ký tự, không dùng placeholder | Tên tổ chức hoặc cá nhân phát triển (VD: `E-Connect Team`, `Experience`) |
| `contributor` | String | Không | Định dạng username GitHub | Tài khoản GitHub của người lập trình chính, ví dụ: `ryzen30xx` |
| `icon` | String | Không | Tên icon Material Symbols | Icon hiển thị trên giao diện (VD: `lightbulb`, `hub`, `developer_board`, `sensors`) |
| `categories` | Array[String] | Không | Mảng chuỗi phân loại | Danh mục tiện ích: `["light", "3rd party"]`, `["hub"]`, `["system"]`, `["switch"]`, `["sensor"]` |
| `description` | String | Có | Chuỗi không rỗng | Tóm tắt chức năng và hướng dẫn sơ lược |
| `provider.key` | String | Có | Slug chữ thường | Khóa định danh nhà cung cấp thiết bị (VD: `yeelight`, `zigbee2mqtt`) |
| `provider.display_name` | String | Có | Chuỗi không rỗng | Tên thương hiệu hiển thị (VD: `Yeelight`, `Zigbee2MQTT`) |
| `package.runtime` | String | Có | Bắt buộc là `"python"` | Môi trường máy ảo thực thi |
| `package.entrypoint` | String | Có | Tệp Python nội bộ (VD: `main.py`) | Đường dẫn tệp chứa các hàm hooks |
| `package.hooks` | Object | Có | Ánh xạ tên hook -> tên hàm Python | Phải chứa: `validate_command`, `execute_command`, `probe_state`. Tùy chọn: `discover_devices` |
| `device_schemas` | Array[Object]| Có | Danh sách ít nhất 1 schema | Danh mục các mẫu thiết bị mà tiện ích cung cấp |

### 3. Chi tiết cấu hình `device_schemas`

Mỗi phần tử trong mảng `device_schemas` định nghĩa giao diện điều khiển và biểu mẫu cấu hình thiết bị:

* **`schema_id`**: Mã định danh schema dạng slug chữ thường (VD: `yeelight_white_light`).
* **`device_type`**: Phân loại thiết bị (`light`, `switch`, `sensor`, `hub`). Nếu không khai báo sẽ kế thừa từ `display.card_type`.
* **`name` / `default_name`**: Tên hiển thị của schema thiết bị.
* **`display.card_type`**: Loại thẻ hiển thị trên Dashboard (`light`, `switch`, `sensor`).
* **`display.capabilities`**: Mảng các tính năng điều khiển:
  * Đèn (`light`): `["power", "brightness", "rgb", "color_temperature"]`
  * Công tắc (`switch`): `["power"]`
  * Cảm biến (`sensor`): `["value"]`
* **`display.temperature_range`**: *(Chỉ dành cho `card_type: light` khi có `color_temperature`)*:
  * `{"min": 1700, "max": 6500}` (đơn vị Kelvin, yêu cầu `min < max`).
* **`config_schema.fields`**: Danh sách các trường cấu hình người dùng nhập khi thêm mới thiết bị:
  * `key`: Slug định danh trường (VD: `ip_address`, `port`).
  * `label`: Nhãn hiển thị trên form giao diện (VD: `"Địa chỉ IP thiết bị"`).
  * `type`: Kiểu dữ liệu, gồm: `"string"`, `"number"`, `"boolean"`, `"password"`.
  * `required`: Boolean (`true` hoặc `false`).
  * `default`: Giá trị mặc định ban đầu (tùy chọn).

### 4. Thẻ máy in 3D (`display.card`, kind `3d_printer`)

Core E-Connect không chứa mã riêng của hãng nào: thẻ máy in trên Dashboard và màn hình chi tiết là một component chung, đọc khối `display.card` trong manifest của bạn. Muốn thêm máy in của một hãng khác, bạn chỉ cần khai báo khối này và viết các hook bên dưới, không phải sửa core. Ví dụ dưới đây dùng hãng giả "Mesh Works".

**Khai báo trong schema:** `display.card_type` là `"3d_printer"`, `display.capabilities` phải ghi rõ (ví dụ `["value", "value1", "value4"]`, kèm `metrics` tương ứng) và `display.card` chứa khối bên dưới (JSON, tối đa 16 KB).

```json
{
  "card_type": "3d_printer",
  "capabilities": ["value", "value1", "value4"],
  "card": {
    "version": 1,
    "kind": "3d_printer",
    "status": {
      "state_keys": ["state"],
      "phases": { "printing": ["RUN"], "paused": ["PAUSE"], "failed": ["ERR"], "finished": ["DONE"] }
    },
    "readings": {
      "progress": { "state_keys": ["percent"] },
      "job_name": { "state_keys": ["job"] },
      "temperatures": [
        { "id": "nozzle", "label_key": "temp.nozzle", "on_card": true, "max": 300,
          "state_keys": ["hotend_c"], "target_keys": ["hotend_target_c"], "set_action": "set_hotend" },
        { "id": "bed", "label_key": "temp.bed", "on_card": true, "max": 120, "state_keys": ["plate_c"] }
      ]
    },
    "preview": {
      "state_keys": { "layers": "mesh_layers" },
      "bed_size_mm": [220, 220],
      "error_codes": ["not_found", "timeout"]
    },
    "start_print": { "files_state_key": "files", "list_action": "ls", "start_action": "start" },
    "actions": {
      "set_hotend": { "payload": { "action": "set_hotend", "celsius": "$value" }, "requires": "control" },
      "ls": { "payload": { "action": "ls" }, "requires": "control" },
      "start": { "payload": { "action": "start", "file": "$file" }, "requires": "control", "when": ["idle", "finished", "failed"] },
      "preview": { "payload": { "action": "fetch_mesh", "retry": "$retry" } },
      "clear_preview_cache": { "payload": { "action": "drop_mesh" } }
    }
  }
}
```

**Các khối của `display.card` (phiên bản 1):**

| Khối | Bắt buộc | Nội dung |
|---|---|---|
| `version`, `kind` | Có | `version` là số nguyên (hiện là `1`), `kind` là `"3d_printer"`. Kind lạ hoặc `version` lớn hơn bản core hỗ trợ vẫn được lưu nhưng giao diện không vẽ thẻ. |
| `status` | Có | `state_keys`: danh sách không rỗng, lấy giá trị đầu tiên khác rỗng trong state. `phases`: object với khóa thuộc `printing`, `paused`, `failed`, `finished`, mỗi khóa là danh sách chuỗi không rỗng. Giá trị trạng thái được so khớp chuỗi con, không phân biệt hoa thường; thứ tự ưu tiên `failed`, `paused`, `printing`, `finished`, còn lại là `idle`; thiết bị offline luôn là `offline`. |
| `readings` | Không | `progress`, `remaining_minutes`, `job_name` (mỗi mục có `state_keys`); `layer` (`current_key`, `total_key`); `temperatures[]` (`id`, `label_key`, `on_card`, `max`, `state_keys`, `target_keys`, `set_action`, `visible_when_key`); `speed` (`state_key`, `levels`, `label_key_prefix`, `action`); `fans[]` (`id`, `label_key`, `state_key`, `action`, `present_when_key`). |
| `light` | Không | `state_key`, `on_value` (không khai báo thì giá trị truthy là bật), `action`. |
| `filament` | Không | Dải nhựa in: `state_key`, `units_key`, `trays_key`, `active_key`, `color_key`, `type_key`, `trays_per_unit`, `color_format`, `title_key`. Thiếu `active_key` thì không có khay đang dùng, thiếu `color_key` thì không có màu, thiếu `type_key` thì loại để trống. |
| `issues` | Không | Mã lỗi thiết bị: `codes_key`, `details_key`, `code_label`, `strip_prefix`, `message_key_prefix`, `group_rules[]` (`prefixes`, `key`), `fallback_group_key`. |
| `control` | Không | `allowed_state_key` (cờ boolean trong state), `denied_reply_marker`, `denied_bridge_ms`, `locked` (`message_key`, `help_title_key`, `help_step_keys`, `recheck_action`). |
| `offline_reasons[]` | Không | Mỗi mục: `state_key`, `starts_with` (chuỗi, bắt buộc), `message_key`. |
| `camera` | Không | `embedded`, `present_key`, `id_keys`, `delivery_state_key` (`"mjpeg"` hoặc `"flv"`), `snapshot_interval_ms` (`mjpeg`, `flv`: số nguyên dương, mặc định 5000 và 10000). |
| `preview` | Không | `state_keys` (`layers`, `filament_colors`, `bbox`), `bed_size_mm` (hai số dương), `default_filament_color`, `poll_ms`, `error_codes`. |
| `start_print` | Không | `files_state_key`, `list_action`, `start_action`, `upload` (`action`, `accept`), `options[]` (`id`, `label_key`, `default`). |
| `actions` | Không | Các lệnh thiết bị có thể gửi, xem bên dưới. |

Mọi trường tên `state_key`, `state_keys` hoặc kết thúc bằng `_key`/`_keys` trong danh sách trên là tên khóa state và phải khớp `^[A-Za-z0-9_]{1,64}$`. Các `set_action`, `action`, `recheck_action`, `list_action`, `start_action`, `upload.action` phải trỏ tới một action đã khai báo trong `actions`, nếu không manifest bị từ chối.

**Action và placeholder.** Mỗi action có `payload` (object, sâu tối đa 2 cấp, giá trị là chuỗi, số, boolean hoặc null), `requires` (`null` hoặc `"control"`), `when` (danh sách pha trong `printing`, `paused`, `idle`, `finished`, `failed`; để trống là mọi pha) và `confirm_key` tùy chọn. Chuỗi bắt đầu bằng `$` trong payload chỉ được là một placeholder sau, nếu không manifest bị từ chối:

- `$value`: giá trị người dùng nhập hoặc chọn (nhiệt độ, tốc độ quạt, mức tốc độ).
- `$power`: bật/tắt đèn.
- `$retry`: `true` khi người dùng bấm thử lại xem trước.
- `$file`: tệp chọn trong danh sách; `$filename` và `$file_base64`: tệp tải lên (tên và nội dung base64).
- `$<id>`: một placeholder cho mỗi `start_print.options[].id` (ví dụ `$timelapse`).

Core gửi payload đã điền tới hook `execute_command` của bạn; `payload.action` là tên hành động bạn xử lý.

**Dạng phản hồi mà core đọc (hook `execute_command` trả về một dict):**

- **Xem trước** (`actions.preview`): `{"status": "ok", "preview": {...}}`. Trong `preview`: `layers` (danh sách lớp) khi đã sẵn sàng; `loading: true` kèm `progress` (`phase` là `connecting`, `downloading` hoặc `parsing`, cùng `downloaded_bytes`, `total_bytes`, `percent`) khi đang tải; `error` là một mã trong `preview.error_codes` khi thất bại (core có sẵn thông báo cho `not_found`, `too_large`, `timeout`, `connection`, `invalid`). Giao diện hỏi lại theo `preview.poll_ms` cho tới khi có `layers` hoặc `error`. Nếu phản hồi không có `preview`, core đọc `layers` từ chính dict (hoặc từ khóa `preview.state_keys.layers`).
- **Danh sách tệp** (`start_print.list_action`): `{"status": "ok", "files": [{"name": "...", "path": "...", "size": 123}]}`. Giao diện hiển thị tệp lấy từ state ở khóa `start_print.files_state_key`, nên extension cũng phải đưa danh sách đó vào state mà `probe_state` trả về (giống `sd_files` của Bambu Lab).
- **Xóa cache xem trước** (`actions.clear_preview_cache`): `{"status": "ok", "cleared_entries": 3, "freed_estimated_bytes": 1048576}`. Hai con số này được dùng cho thông báo "đã xóa". Core đồng thời xóa các khóa nặng khỏi state đã lưu của thiết bị.
- **Từ chối điều khiển:** nếu máy in không cho điều khiển, hãy ném `ExtensionRuntimeError` (import từ `app.services.extension_runtime_api`) có thông điệp bắt đầu bằng `control.denied_reply_marker`. Core khóa các nút điều khiển ngay; sau đó chỉ cờ `control.allowed_state_key` trong state quyết định khóa hay mở.

**Khóa state nặng.** Các khóa `model_layers`, `preview_layers`, `gcode_state` và khóa khai báo ở `preview.state_keys.layers` không bao giờ được lưu vào `last_state`, không được phát qua WebSocket, không vào lịch sử và log. Dữ liệu lớp chỉ đến giao diện qua phản hồi xem trước ở trên. Các lệnh trả lời một lần (action của `list_files`, `preview`, `clear_preview_cache` và `list_action`, cùng phản hồi `status: "ok"` có `preview`, `files` hoặc `cache` mà không có khóa đo lường như khóa nhiệt độ khai báo trong `readings.temperatures`) cũng không được lưu làm state.

**Giao diện.** Reading có `id` là `nozzle` hoặc `bed` được gán icon đầu in và bàn in; các id khác không có icon. Khi `preview.bed_size_mm` không khai báo, khung xem trước 3D dùng bàn in 256 x 256 mm. Icon của extension lấy từ `manifest.icon`: đường dẫn ảnh trong gói (ví dụ `assets/mesh.svg`, phục vụ qua `/extensions/<extension_id>/icon`) hoặc tên Material Symbols. Mọi `*_key` hiển thị (nhãn, thông báo, bước hướng dẫn, `confirm_key`) tra trong `locales/<ngôn ngữ>.json` của extension, mục `messages`, khai báo ở `manifest.i18n`; nếu thiếu, core thử khóa `printer.*` có sẵn, rồi dùng phần cuối của khóa. Mã lỗi thiết bị tra theo `<message_key_prefix><MÃ>` (đã bỏ `strip_prefix`, viết hoa, `_` thành `-`), rồi tới khóa nhóm trong `group_rules`.

**Hook camera và dọn cache** (khai báo tên hàm trong `package.hooks`, trừ `clear_cache`). Core truyền thiết bị đã serialize (dict có `device_id`, `config`, `last_state`, `schema_snapshot`, ...) làm đối số đầu tiên:

| Hook | Chữ ký | Trả về |
|---|---|---|
| `camera_source` | `camera_source(device) -> dict \| None` | `{"mode": "url", "url": "rtsps://...", "username": ..., "password": ..., "transport": "tcp"\|"udp", "codec": ...}` để core tự giải mã RTSP, hoặc `{"mode": "native"}` để core dùng `camera_snapshot` và `camera_stream`. `None` là không có camera. Kết quả được cache 30 giây (lỗi 10 giây) cho mỗi thiết bị. |
| `camera_snapshot` | `camera_snapshot(device, timeout: float) -> bytes \| None` | Một khung JPEG (core gọi với `timeout` 12 giây, giới hạn hook 14 giây). `None` hoặc rỗng trả về lỗi 504. Kết quả được cache 5 giây. |
| `camera_stream` | `camera_stream(device) -> Iterator[bytes]` | Bộ sinh các đoạn MJPEG (core đóng thành `multipart/x-mixed-replace`; chunk rỗng bị bỏ qua). Đóng iterator khi người xem rời đi để giải phóng phiên. |
| `clear_cache` | `clear_cache() -> None` | Hàm cấp module, không đối số, không cần khai báo trong `package.hooks`. Core gọi khi dọn bộ nhớ runtime extension (gỡ extension hoặc cài từ marketplace); giá trị trả về bị bỏ qua và ngoại lệ bị nuốt. Dùng để giải phóng cache nội bộ như cache xem trước. |

`clear_cache()` chỉ là hook dọn dẹp của runtime. Nút xóa cache do người dùng bấm là action `clear_preview_cache`, bạn xử lý trong `execute_command`.

---

## 🛡️ Quy Chuẩn Bảo Mật & Chống Mã Độc (Anti-Malware Policy)

Tiện ích mở rộng E-Connect chỉ được phép giao tiếp phần cứng qua giao thức mạng hoặc cổng truyền thông chuyên dụng. Hệ thống CI/CD sử dụng cơ chế **AST (Abstract Syntax Tree) Static Analysis** và bộ quét lỗ hổng **Bandit** để tự động kiểm duyệt.

> [!CAUTION]
> Các hành vi sau đây bị **CẤM TUYỆT ĐỐI** và sẽ khiến quy trình CI/CD đánh trượt ngay lập tức:
>
> 1. **Thực thi tiến trình hệ điều hành**:
>    - Cấm import hoặc gọi: `subprocess` (`Popen`, `run`, `call`), `os.system()`, `os.popen*()`, `os.spawn*()`, `os.exec*()`, `pty.spawn()`.
> 2. **Thực thi mã động & Obfuscation**:
>    - Cấm gọi: `eval()`, `exec()`, `compile()`, `__import__()` động.
> 3. **Truy cập tệp tin nhạy cảm của máy chủ host**:
>    - Cấm truy vấn chuỗi đường dẫn nhắm vào: `/etc/passwd`, `/etc/shadow`, `/etc/econnect`, `/var/lib/econnect`, `/var/run/docker.sock`, `.ssh/`, `.bash_history`.
> 4. **Tạo kết nối ngầm & Reverse Shell**:
>    - Cấm sử dụng `os.dup2()` hoặc kỹ thuật gắn socket trực tiếp vào stdin/stdout.
> 5. **Thư viện can thiệp bộ nhớ & bắt phím (Keylogger)**:
>    - Cấm các module: `ctypes`, `pynput`, `keyboard`, `scapy`.

---

## 🧪 Hướng Dẫn Kiểm Thử Tại Local (Validation CLI)

Trước khi commit mã nguồn hoặc tạo Pull Request, nhà phát triển hãy tự kiểm tra tiện ích tại máy cục bộ bằng công cụ thẩm định đi kèm:

### 1. Cài đặt môi trường kiểm thử
```bash
# Cài đặt công cụ quét bảo mật tĩnh Bandit
python3 -m pip install bandit
```

### 2. Chạy lệnh kiểm tra

```bash
# 1. Kiểm tra một thư mục tiện ích cụ thể:
python3 .github/scripts/validate_extensions.py smart_lighting_pro

# 2. Kiểm tra chỉ các tiện ích có thay đổi (so với commit trước hoặc working tree):
python3 .github/scripts/validate_extensions.py --changed-only

# 3. Quét toàn bộ repository:
python3 .github/scripts/validate_extensions.py --all
```

Khi kiểm tra thành công, kết quả hiển thị dạng:
```text
======================================================================
🛡️  E-CONNECT MARKETPLACE: EXTENSION VALIDATOR & SECURITY AUDITOR
    Target Extensions: 1 folder(s) selected for audit
======================================================================

📂 [1/1] Auditing Extension Folder: smart_lighting_pro
  ------------------------------------------------------------------
  ✓ Manifest: manifest.json parsed directly from folder
  ✓ Format: E-Connect v1.0 Standard
  ✓ Identity: id='smart_lighting_pro' | version='1.0.0'
  ✓ Author: 'Experience' -> VERIFIED DEVELOPER (Partner)
  ✓ Contributor: @ryzen30xx
  ✓ Icon: lightbulb
  ✓ Categories: light, 3rd party
  ✓ Entrypoint: 'main.py' verified
  ✓ Codebase: 2 Python file(s) parsed & audited
  ✓ Security AST: No shell/subprocess, no eval/exec, no host tampering
  ✓ Device Schemas: 1 schema(s) verified
  ✅ VERDICT: PASS (Authentic, compliant & safe)

======================================================================
🎉 AUDIT PASSED: All 1 extension(s) verified 100% compliant and secure!
```

---

## 🚀 Quy Trình Tự Động Hóa (CI/CD Pipeline) & Đóng Góp Tiện Ích

Hệ thống CI/CD được thiết lập qua GitHub Actions tại [`.github/workflows/validate-extensions.yml`](.github/workflows/validate-extensions.yml):

* **Khi có Pull Request**: CI tự động phát hiện các thư mục tiện ích mới hoặc được sửa đổi và chạy chế độ `--changed-only` để đảm bảo tốc độ phản hồi nhanh.
* **Khi Push vào `main`**: CI tự động kiểm tra toàn diện 100% tiện ích (`--all`) nhằm đảm bảo tính toàn vẹn tuyệt đối trên nhánh chính.
* **Báo cáo trực quan**: Tự động xuất bảng tổng kết trạng thái thẩm định vào GitHub Actions Step Summary.

### Các bước đóng góp một Extension mới:

1. **Fork** repository `econnect_extensions` về tài khoản GitHub cá nhân.
2. Tạo một thư mục mới tại thư mục gốc với tên tiện ích (ví dụ: `my_sensor_extension/`).
3. Khởi tạo tệp `manifest.json` theo đúng [đặc tả kỹ thuật](#-hướng-dẫn-viết-manifestjson-chuẩn-specification-v10).
4. Viết mã xử lý logic trong `main.py` thực hiện đầy đủ 3 hooks bắt buộc (`validate_command`, `execute_command`, `probe_state`).
5. Kiểm tra vệ sinh thư mục (xóa bỏ file cache `__pycache__`, file ẩn `.DS_Store`).
6. Chạy công cụ kiểm thử:
   ```bash
   python3 .github/scripts/validate_extensions.py my_sensor_extension
   ```
7. Commit thay đổi, push lên GitHub và tạo **Pull Request** vào nhánh `main` hoặc `dev`. Hệ thống CI/CD sẽ tự động phân tích và phản hồi kết quả trong vòng vài giây.
