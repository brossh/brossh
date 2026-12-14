






import java.nio.file.Paths;

import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;

public class MinaSftpServer {
    public static void main(String[] args) throws Exception {
        SshServer sshd = SshServer.setUpDefaultServer();
        sshd.setHost("127.0.0.1");
        sshd.setPort(0);
        sshd.setKeyPairProvider(new SimpleGeneratorHostKeyProvider());
        sshd.setPasswordAuthenticator((user, password, session) -> "pw".equals(password));
        sshd.setFileSystemFactory(new VirtualFileSystemFactory(Paths.get(args[0]).toAbsolutePath()));
        sshd.setSubsystemFactories(java.util.List.of(new SftpSubsystemFactory()));
        sshd.start();
        System.out.println("PORT " + sshd.getPort());
        System.out.flush();
        Thread.currentThread().join();
    }
}
