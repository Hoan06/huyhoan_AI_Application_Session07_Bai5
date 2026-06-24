1. Mô tả ý đồ thiết kế quy trình giải mã và kiểm thử lỗi
   Về mặt bảo mật (Security): Ý đồ thiết kế cốt lõi là bảo vệ tính toàn vẹn và bí mật của hệ thống. Mã nguồn tuân thủ tiêu chuẩn Java 17, sử dụng thuật toán mã hóa đối xứng AES (AES/ECB/PKCS5Padding hoặc AES/CBC/...). Toàn bộ thông tin nhạy cảm của mật khẩu gốc hoặc khóa bí mật tuyệt đối không được ghi ra log hệ thống khi xảy ra lỗi để tránh lỗ hổng rò rỉ thông tin log (Log Injection/Log Leakage).

Về mặt kiến trúc & xử lý ngoại lệ: Các lỗi kỹ thuật cấp thấp của Java như BadPaddingException, InvalidKeyException sẽ được che giấu bằng cách bọc lại thành một ngoại lệ tùy chỉnh duy nhất là DecryptionException. Điều này giúp lớp Client sử dụng không bị phụ thuộc vào cài đặt mã hóa bên dưới.

Về mặt kiểm thử (Testing): Sử dụng JUnit 5 nhằm bao phủ toàn bộ các kịch bản bất thường (What-if) từ dữ liệu đầu vào null, trống cho đến sai khóa cấu hình, bảo đảm code luôn hoạt động bền bỉ, an toàn trước khi đẩy lên production.

2. Nội dung Prompt gửi AI (Chứa kịch bản What-if)
   Prompt: > Bạn là một kỹ sư hệ thống (System Architect) kiêm chuyên gia bảo mật Java. Hãy thiết kế và viết mã nguồn cho một module bảo mật có tên là SecurityDecryptor phục vụ cho ứng dụng tài chính với các yêu cầu nghiêm ngặt sau:

1. Yêu cầu chức năng & Công nghệ:

Viết bằng Java 17, chỉ sử dụng thư viện bảo mật mặc định javax.crypto và java.security, không dùng thư viện ngoài.

Xây dựng phương thức: public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException. Phương thức này sử dụng thuật toán AES để giải mã chuỗi mật khẩu cơ sở dữ liệu đã bị mã hóa.

2. Kịch bản bẫy lỗi và Xử lý ngoại lệ (What-if scenario):

Tạo một ngoại lệ tùy chỉnh (Custom Runtime Exception) tên là DecryptionException.

Chuyện gì xảy ra nếu: Chuỗi mật khẩu bị rỗng/null, hoặc khóa secretKey bị null/sai định dạng/sai giá trị dẫn đến không giải mã được?

Yêu cầu xử lý: Bạn phải bắt toàn bộ các ngoại lệ hệ thống như BadPaddingException, InvalidKeyException, IllegalBlockSizeException, NoSuchAlgorithmException, NoSuchPaddingException. Khi bắt được, hãy ném ra DecryptionException kèm thông báo chung an toàn (ví dụ: "Giải mã thất bại do cấu hình hoặc khóa không hợp lệ").

Ràng buộc bảo mật log: Sử dụng mã giả lập log hoặc ghi log lỗi, tuyệt đối không được in chuỗi encryptedPassword hoặc secretKey gốc ra log để tránh rò rỉ thông tin nhạy cảm.

3. Kịch bản kiểm thử:

Tạo một lớp kiểm thử SecurityDecryptorTest bằng JUnit 5 bao phủ đầy đủ các trường hợp: Giải mã thành công, đầu vào null/rỗng, và trường hợp sai secretKey phải ném ra DecryptionException.

Hãy trả về mã nguồn hoàn chỉnh dạng Markdown block.

3. Minh chứng thực tế: Kết quả phản hồi và Sinh mã nguồn của AI
   💻 Lớp ngoại lệ tùy chỉnh: DecryptionException.java
   Java
   package com.rikkei.security;

/\*\*

- Ngoại lệ bảo mật tùy chỉnh dùng để che giấu các lỗi mã hóa cấp thấp.
  \*/
  public class DecryptionException extends RuntimeException {
  public DecryptionException(String message) {
  super(message);
  }

      public DecryptionException(String message, Throwable cause) {
          super(message, cause);
      }

  }
  💻 Lớp xử lý giải mã: SecurityDecryptor.java
  Java
  package com.rikkei.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/\*\*

- Cổng giải mã cấu hình bảo mật ứng dụng tài chính sử dụng AES.
  \*/
  public class SecurityDecryptor {

      private static final String ALGORITHM = "AES";
      // Sử dụng log mô phỏng (Có thể thay bằng SLF4J @Slf4j trong thực tế)
      private static final java.util.logging.Logger logger = java.util.logging.Logger.getLogger(SecurityDecryptor.class.getName());

      /**
       * Giải mã chuỗi mật khẩu cấu hình bằng thuật toán AES.
       *
       * @param encryptedPassword Chuỗi mật khẩu đã mã hóa (Base64)
       * @param secretKey Khóa bí mật giải mã (Độ dài chuẩn 16, 24, hoặc 32 bytes)
       * @return Mật khẩu gốc sau khi giải mã thành công
       * @throws DecryptionException Nếu có bất kỳ lỗi nào xảy ra trong quá trình giải mã
       */
      public String decrypt(String encryptedPassword, String secretKey) {
          // 1. Kịch bản bẫy lỗi What-if: Dữ liệu đầu vào bị null hoặc trống
          if (encryptedPassword == null || encryptedPassword.isBlank() || secretKey == null || secretKey.isBlank()) {
              logger.warning("Yêu cầu giải mã bị từ chối: Chuỗi mã hóa hoặc khóa bí mật bị null/rỗng.");
              throw new DecryptionException("Dữ liệu đầu vào giải mã không hợp lệ.");
          }

          try {
              // Chuẩn hóa khóa mật mã
              byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
              if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
                  throw new DecryptionException("Khóa bí mật có độ dài không hợp lệ cho thuật toán AES.");
              }

              SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, ALGORITHM);
              Cipher cipher = Cipher.getInstance(ALGORITHM);
              cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);

              // Giải mã Base64 trước khi thực hiện giải mã AES
              byte[] decodedBytes = Base64.getDecoder().decode(encryptedPassword);
              byte[] decryptedBytes = cipher.doFinal(decodedBytes);

              return new String(decryptedBytes, StandardCharsets.UTF_8);

          } catch (IllegalArgumentException e) {
              // Bắt lỗi nếu chuỗi mật khẩu không phải định dạng hợp lệ của Base64
              logger.severe("Lỗi bảo mật: Chuỗi đầu vào không tuân thủ định dạng Base64.");
              throw new DecryptionException("Quá trình giải mã thất bại: Định dạng dữ liệu sai.", e);

          } catch (GeneralSecurityException e) {
              // 2. Kịch bản bẫy lỗi What-if: Bắt các lỗi BadPaddingException, InvalidKeyException bảo mật
              // KHÔNG in biến 'encryptedPassword' hay 'secretKey' ra log để tránh rò rỉ dữ liệu nhạy cảm
              logger.severe("Lỗi bảo mật hệ thống: Thao tác giải mã mật mã thất bại (Sai khóa hoặc dữ liệu bị sửa đổi).");
              throw new DecryptionException("Quá trình giải mã thất bại: Khóa không đúng hoặc cấu hình sai.", e);
          }
      }

  }
  🧪 Bộ mã nguồn kiểm thử: SecurityDecryptorTest.java
  Java
  package com.rikkei.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.jupiter.api.Assertions.\*;

class SecurityDecryptorTest {

    private SecurityDecryptor decryptor;
    private final String rawPassword = "MySuperSecretPassword2026";
    private final String validKey = "RikkeiEduKey1234"; // Khóa 16-bytes hợp lệ
    private String encryptedPasswordBase64;

    @BeforeEach
    void setUp() throws Exception {
        decryptor = new SecurityDecryptor();

        // Tạo sẵn một chuỗi mã hóa chuẩn để phục vụ việc test
        SecretKeySpec secretKeySpec = new SecretKeySpec(validKey.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec);
        byte[] encryptedBytes = cipher.doFinal(rawPassword.getBytes(StandardCharsets.UTF_8));
        encryptedPasswordBase64 = Base64.getEncoder().encodeToString(encryptedBytes);
    }

    @Test
    @DisplayName("Nghiệm thu luồng thành công (Happy Path) - Khóa đúng và dữ liệu chuẩn")
    void testDecryptSuccess() {
        String decryptedResult = decryptor.decrypt(encryptedPasswordBase64, validKey);
        assertEquals(rawPassword, decryptedResult, "Mật khẩu giải mã phải trùng khớp với mật khẩu gốc.");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("Kịch bản What-if: Chuỗi mã hóa đầu vào bị null hoặc rỗng")
    void testDecryptWithInvalidEncryptedPassword(String invalidPassword) {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(invalidPassword, validKey);
        }, "Hệ thống phải chặn và ném DecryptionException khi chuỗi mật khẩu trống.");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("Kịch bản What-if: Khóa giải mã secretKey bị null hoặc rỗng")
    void testDecryptWithInvalidKey(String invalidKey) {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(encryptedPasswordBase64, invalidKey);
        }, "Hệ thống phải chặn và ném DecryptionException khi khóa giải mã trống.");
    }

    @Test
    @DisplayName("Kịch bản What-if: Khóa giải mã bị sai giá trị (Gây lỗi BadPaddingException)")
    void testDecryptWithWrongSecretKey() {
        String wrongKey = "WrongSecretKey99"; // Khóa cùng độ dài 16 bytes nhưng sai ký tự

        DecryptionException exception = assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(encryptedPasswordBase64, wrongKey);
        });

        // Kiểm tra xem lỗi gốc có được bọc cẩn thận hay không
        assertTrue(exception.getMessage().contains("Khóa không đúng hoặc cấu hình sai"));
    }

}
