pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
    }

    triggers {
        pollSCM('H/5 * * * *')
    }

    stages {
        stage('Construccion') {
            steps {
                sh 'docker build -t securedev-app:${BUILD_NUMBER} .'
            }
        }

        stage('Pruebas') {
            steps {
                sh '''
                    docker run --rm securedev-app:${BUILD_NUMBER} \
                    python -c "from vulnerable_xss_flask import app; r = app.test_client().get('/?input=SecureDev'); assert r.status_code == 200; assert b'SecureDev' in r.data; print('Prueba exitosa')"
                '''
            }
        }

        stage('Despliegue') {
            steps {
                sh '''
                    docker rm -f securedev-app || true

                    docker run -d \
                        --name securedev-app \
                        --network securedev-net \
                        -p 127.0.0.1:5000:5000 \
                        securedev-app:${BUILD_NUMBER}
                '''
            }
        }
    }

    post {
        success {
            echo 'Pipeline ejecutado correctamente'
        }

        failure {
            echo 'Error en el pipeline'
        }
    }
}
