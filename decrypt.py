import os
import hashlib
import argparse

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.backends import default_backend
except ImportError:
    print("Vui lòng cài đặt thư viện cryptography trước khi chạy script:")
    print("Chạy lệnh: pip install cryptography")
    exit(1)

def decrypt_zalo_zip(input_file, output_file, password):
    # Tạo Key (SHA-256 của password)
    key = hashlib.sha256(password.encode('utf-8')).digest()
    
    # Tạo IV ("zie" + 13 ký tự đầu của password)
    iv_string = "zie" + password[:13]
    iv = iv_string.encode('utf-8')
    
    if len(iv) != 16:
        print(f"Lỗi: Chiều dài IV không hợp lệ ({len(iv)} bytes). Password phải có ít nhất 13 ký tự.")
        return False
        
    print(f"[*] Key (Hex): {key.hex()}")
    print(f"[*] IV (Hex) : {iv.hex()} (tạo từ chuỗi: '{iv_string}')")
    
    # Khởi tạo thuật toán giải mã AES-256-CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    # Dùng PKCS7 unpadder để loại bỏ padding sau khi giải mã
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    
    try:
        with open(input_file, 'rb') as f_in, open(output_file, 'wb') as f_out:
            while True:
                chunk = f_in.read(64 * 1024)
                if not chunk:
                    break
                
                # Giải mã chunk
                decrypted_chunk = decryptor.update(chunk)
                
                # Bỏ padding chunk và ghi ra file
                unpadded_chunk = unpadder.update(decrypted_chunk)
                f_out.write(unpadded_chunk)
            
            # Xử lý đoạn block cuối cùng
            decrypted_final = decryptor.finalize()
            final_unpadded = unpadder.update(decrypted_final) + unpadder.finalize()
            f_out.write(final_unpadded)
            
        print(f"\n[+] Giải mã thành công!")
        print(f"[+] File lưu tại: {output_file}. Vui lòng đổi phần mở rộng từ .zip sang .tar để sử dụng")
        return True
    except ValueError as ve:
        print(f"\n[-] Giải mã thất bại: Sai mật khẩu (Lỗi padding PKCS7: {ve})")
        # Xóa file lỗi nếu có
        if os.path.exists(output_file):
            os.remove(output_file)
        return False
    except Exception as e:
        print(f"\n[-] Lỗi trong quá trình giải mã: {e}")
        return False

def main():
    parser = argparse.ArgumentParser(description="Giải mã file Xuất Dữ Liệu Zalo (.zl.zip)")
    parser.add_argument("-i", "--input", help="Đường dẫn tới file .zl.zip (nếu bỏ trống, tự tìm trong folder hiện tại)")
    parser.add_argument("-o", "--output", help="Đường dẫn file .zip đầu ra")
    parser.add_argument("-p", "--password", help="Mật khẩu hoặc Zalo User ID (UID)")
    
    args = parser.parse_args()
    
    input_file = args.input
    password = args.password
    
    # Nếu không truyền input_file, tự động tìm file .zl.zip trong cùng thư mục
    if not input_file:
        current_dir = os.getcwd()
        files = [f for f in os.listdir(current_dir) if f.endswith('.zl.zip')]
        if not files:
            print(f"[-] Không tìm thấy file .zl.zip nào trong thư mục {current_dir}.")
            print("Vui lòng đặt script vào cùng thư mục với file .zl.zip, hoặc chỉ định đường dẫn qua tham số -i")
            return
        
        # Lấy file đầu tiên tìm được
        input_file = files[0]
        print(f"[*] Tự động phát hiện file: {input_file}")
    
    if not os.path.exists(input_file):
        print(f"[-] Không tìm thấy file: {input_file}")
        return
        
    # Yêu cầu nhập mật khẩu nếu chưa truyền vào CLI
    if not password:
        password = input("[?] Nhập Zalo key tìm được: ")
        
    output_file = args.output
    if not output_file:
        dir_name = os.path.dirname(os.path.abspath(input_file))
        base_name = os.path.basename(input_file)
        if base_name.endswith('.zl.zip'):
            out_name = "decrypted_" + base_name[:-7] + ".zip"
        else:
            out_name = "decrypted_" + base_name + ".zip"
        output_file = os.path.join(dir_name, out_name)
        
    print(f"[*] Đang tiến hành giải mã: {input_file} ...")
    decrypt_zalo_zip(input_file, output_file, password)

if __name__ == "__main__":
    main()