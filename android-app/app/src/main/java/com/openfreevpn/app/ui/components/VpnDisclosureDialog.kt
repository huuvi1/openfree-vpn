package com.openfreevpn.app.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * Mandatory Prominent Disclosure dialog required by Google Play VpnService policy
 * before calling VpnService.prepare() or starting a tunnel.
 */
@Composable
fun VpnDisclosureDialog(
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDecline,
        title = {
            Text(
                text = "Thông báo quyền riêng tư & VpnService",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            Column {
                Text(
                    text = "OpenFreeVPN sử dụng Android VpnService để tạo đường hầm mã hóa ở cấp thiết bị nhằm chuyển tiếp lưu lượng mạng qua máy chủ VPN do bạn chọn.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "• Chúng tôi KHÔNG thu thập, lưu trữ hay bán lịch sử duyệt web của bạn.\n" +
                        "• Ứng dụng KHÔNG chặn, chèn hay thay đổi quảng cáo của ứng dụng khác.\n" +
                        "• Các máy chủ miễn phí đến từ nguồn cộng đồng công khai (VPNGate, GitHub). Không nên truyền dữ liệu cực kỳ nhạy cảm qua máy chủ công cộng không rõ chủ sở hữu.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            Button(onClick = onAccept) {
                Text("Tôi hiểu & Đồng ý")
            }
        },
        dismissButton = {
            TextButton(onClick = onDecline) {
                Text("Để sau")
            }
        },
    )
}
