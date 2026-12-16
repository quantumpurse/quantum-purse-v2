//! One message on a stream: its length as an unsigned varint, then that
//! many bytes of JSON. Both Khie protocols send one request and one response
//! per stream, each framed like this.

use std::io;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Reads one message of at most `max` bytes. The length is checked before
/// anything is allocated for the body, so a peer cannot make this wallet
/// reserve more than `max`.
pub(crate) async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    max: usize,
) -> io::Result<Vec<u8>> {
    let mut length: usize = 0;
    let mut shift = 0;
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        length |= usize::from(byte[0] & 0x7f) << shift;
        if length > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("message is longer than {} bytes", max),
            ));
        }
        if byte[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
        // A length that fits `max` needs fewer bits than this, so a longer
        // prefix is padding or an overflow.
        if shift > 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message length prefix is too long",
            ));
        }
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

/// Writes one message. The other side accepts only the shortest form of
/// the length, which is the form written here.
pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    body: &[u8],
) -> io::Result<()> {
    let mut buffer = unsigned_varint::encode::usize_buffer();
    let prefix = unsigned_varint::encode::usize(body.len(), &mut buffer);
    stream.write_all(prefix).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use futures::io::Cursor;

    use super::*;

    #[tokio::test]
    async fn a_written_message_reads_back() {
        let body = vec![7u8; 300];
        let mut wire = Cursor::new(Vec::new());
        write_frame(&mut wire, &body).await.unwrap();
        let bytes = wire.into_inner();
        // 300 = 0b1_0010_1100: low seven bits with the "more" bit, then 2.
        assert_eq!(&bytes[..2], &[0xac, 0x02]);

        let read = read_frame(&mut Cursor::new(bytes), 1024).await.unwrap();

        assert_eq!(read, body);
    }

    #[tokio::test]
    async fn a_message_over_the_limit_is_refused_before_its_body_is_read() {
        // Announces 1025 bytes and sends none of them.
        let mut wire = Cursor::new(vec![0x81, 0x08]);

        let error = read_frame(&mut wire, 1024).await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_length_prefix_that_never_ends_is_refused() {
        let mut wire = Cursor::new(vec![0x80; 16]);

        let error = read_frame(&mut wire, 1 << 20).await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
